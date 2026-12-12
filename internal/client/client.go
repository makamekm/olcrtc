// Package client implements the local SOCKS5 client side of the olcrtc tunnel.
package client

import (
	"sync/atomic"

	"context"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/openlibrecommunity/olcrtc/internal/directpath"
	"github.com/openlibrecommunity/olcrtc/internal/lanaccess"
	"github.com/openlibrecommunity/olcrtc/internal/transport"
	"io"
	"net"
	"sync"
	"time"

	"github.com/openlibrecommunity/olcrtc/internal/crypto"
	"github.com/openlibrecommunity/olcrtc/internal/link"
	"github.com/openlibrecommunity/olcrtc/internal/logger"
	"github.com/openlibrecommunity/olcrtc/internal/muxconn"
	"github.com/openlibrecommunity/olcrtc/internal/names"
	"github.com/xtaci/smux"
)

var (
	// ErrConnectFailed is returned when a tunnel connection fails.
	ErrConnectFailed = errors.New("tunnel connection failed")
	// ErrProxyAuth is returned when SOCKS proxy authentication fails.
	ErrProxyAuth = errors.New("SOCKS proxy auth failed")
	// ErrKeySize is returned when the encryption key is not 32 bytes.
	ErrKeySize = errors.New("key must be 32 bytes")
	// ErrInvalidSOCKSVersion is returned when the SOCKS version is not 5.
	ErrInvalidSOCKSVersion = errors.New("invalid socks version")
	// ErrUnsupportedSOCKSCommand is returned for unsupported SOCKS commands.
	ErrUnsupportedSOCKSCommand = errors.New("unsupported socks command")
	// ErrUnsupportedAddressType is returned for unsupported SOCKS address types.
	ErrUnsupportedAddressType = errors.New("unsupported address type")
	// ErrRemoteNotReady is returned when the server-side stream fails to signal readiness.
	ErrRemoteNotReady = errors.New("remote not ready")
	// ErrSOCKSAuthFailed is returned when username/password authentication is rejected.
	ErrSOCKSAuthFailed = errors.New("SOCKS5 authentication failed")
	// ErrSOCKSCredTooLong is returned when a SOCKS5 username or password exceeds 255 bytes.
	ErrSOCKSCredTooLong = errors.New("socks5 user/pass exceeds 255 bytes")
)

// Client handles local SOCKS5 connections and tunnels them to the server.
type Client struct {
	ln             link.Link
	cipher         *crypto.Cipher
	conn           *muxconn.Conn
	session        *smux.Session
	sessMu         sync.RWMutex
	reconnectMu    sync.Mutex
	sessionChanged chan struct{}
	shuttingDown   bool
	clientID       string
	dnsServer      string
	socksUser      string
	socksPass      string
	keyInUse       atomic.Bool // the server serves another device with this key
}

// Run starts the client with the specified parameters.
func Run(
	ctx context.Context,
	linkName,
	transportName,
	carrierName,
	roomURL,
	keyHex,
	clientID string,
	localAddr string,
	dnsServer,
	socksUser string,
	socksPass string,
	videoWidth int,
	videoHeight int,
	videoFPS int,
	videoBitrate string,
	videoHW string,
	videoQRSize int,
	videoQRRecovery string,
	videoCodec string,
	videoTileModule int,
	videoTileRS int,
	vp8FPS int,
	vp8BatchSize int,
	seiFPS int,
	seiBatchSize int,
	seiFragmentSize int,
	seiAckTimeoutMS int,
) error {
	return RunWithReady(
		ctx, linkName, transportName, carrierName, roomURL, keyHex, clientID, localAddr,
		dnsServer, socksUser, socksPass, nil,
		videoWidth, videoHeight, videoFPS, videoBitrate, videoHW,
		videoQRSize, videoQRRecovery, videoCodec, videoTileModule, videoTileRS,
		vp8FPS, vp8BatchSize,
		seiFPS, seiBatchSize, seiFragmentSize, seiAckTimeoutMS,
	)
}

// RunWithReady is like Run but accepts a callback that is called when the client is ready.
func RunWithReady(
	ctx context.Context,
	linkName,
	transportName,
	carrierName,
	roomURL,
	keyHex,
	clientID string,
	localAddr string,
	dnsServer,
	socksUser string,
	socksPass string,
	onReady func(),
	videoWidth int,
	videoHeight int,
	videoFPS int,
	videoBitrate string,
	videoHW string,
	videoQRSize int,
	videoQRRecovery string,
	videoCodec string,
	videoTileModule int,
	videoTileRS int,
	vp8FPS int,
	vp8BatchSize int,
	seiFPS int,
	seiBatchSize int,
	seiFragmentSize int,
	seiAckTimeoutMS int,
) error {
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	cipher, err := setupCipher(keyHex)
	if err != nil {
		return fmt.Errorf("setupCipher failed: %w", err)
	}

	c := &Client{cipher: cipher, clientID: clientID, dnsServer: dnsServer, socksUser: socksUser, socksPass: socksPass}

	if err := c.bringUpLink(
		runCtx, linkName, transportName, carrierName, roomURL, cancel,
		dnsServer, "", 0,
		videoWidth, videoHeight, videoFPS, videoBitrate, videoHW,
		videoQRSize, videoQRRecovery, videoCodec, videoTileModule, videoTileRS,
		vp8FPS, vp8BatchSize,
		seiFPS, seiBatchSize, seiFragmentSize, seiAckTimeoutMS,
	); err != nil {
		return err
	}
	defer c.shutdown()

	lc := net.ListenConfig{}
	listener, err := lc.Listen(runCtx, "tcp4", localAddr)
	if err != nil {
		return fmt.Errorf("failed to listen on %s: %w", localAddr, err)
	}
	defer func() { _ = listener.Close() }()

	logger.Infof("SOCKS5 server listening on %s", localAddr)

	if onReady != nil {
		onReady()
	}

	go c.acceptLoop(runCtx, listener)
	go c.directPathLoop(runCtx)

	<-runCtx.Done()
	if c.keyInUse.Load() {
		return transport.ErrKeyInUse
	}
	return nil
}

// directPathLoop keeps trying to add a peer-to-peer data channel next to the
// conference path. Traffic moves to it while it is healthy and falls back to
// the conference path without resetting sessions when it is not.
func (c *Client) directPathLoop(ctx context.Context) {
	if !directpath.ClientEnabled() {
		return
	}
	la, ok := c.ln.(directpath.LinkAttacher)
	if !ok {
		return
	}
	const firstRetry = 3 * time.Second
	wait := firstRetry
	for {
		c.sessMu.RLock()
		sess, changed := c.session, c.sessionChanged
		c.sessMu.RUnlock()
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-changed:
			timer.Stop()
			wait = firstRetry
			continue
		case <-timer.C:
		}
		path, err := c.negotiateDirect(ctx, sess)
		select {
		case <-changed:
			if path != nil {
				path.Close()
			}
			wait = firstRetry
			continue
		default:
		}
		switch {
		case errors.Is(err, directpath.ErrUnsupported):
			logger.Infof("direct path: not offered by server; staying on the conference path")
			wait = 10 * time.Minute
			continue
		case err != nil:
			logger.Infof("direct path: %v", err)
			wait = min(max(wait*2, 15*time.Second), 5*time.Minute)
			continue
		}
		if !la.AttachDirectPath(path) {
			path.Close()
			return
		}
		logger.Infof("direct path: connected")
		connectedAt := time.Now()
		select {
		case <-ctx.Done():
			path.Close()
			return
		case <-path.Done():
		}
		// A path that dies right after connecting (a network that lets the
		// first packets through and then drops them) must not flap: every
		// loss stalls traffic for a few seconds before the conference path
		// takes over. Back off unless the path held for a while.
		if lived := time.Since(connectedAt); lived < time.Minute {
			wait = min(max(wait*2, 30*time.Second), 10*time.Minute)
			logger.Infof("direct path: lost after %v; retrying in %v", lived.Round(time.Second), wait)
		} else {
			wait = 5 * time.Second
			logger.Infof("direct path: lost; renegotiating")
		}
	}
}

func (c *Client) negotiateDirect(ctx context.Context, sess *smux.Session) (*directpath.Path, error) {
	if sess == nil || sess.IsClosed() {
		return nil, errors.New("tunnel session not ready")
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	go func() {
		select {
		case <-ctx.Done():
		case <-sess.CloseChan():
			cancel()
		}
	}()
	stream, err := sess.OpenStream()
	if err != nil {
		return nil, fmt.Errorf("open signalling stream: %w", err)
	}
	defer func() { _ = stream.Close() }()
	req, err := json.Marshal(map[string]any{"cmd": directpath.Command, "clientId": c.clientID})
	if err != nil {
		return nil, fmt.Errorf("marshal direct request: %w", err)
	}
	_ = stream.SetDeadline(time.Now().Add(30 * time.Second))
	if _, err := stream.Write(req); err != nil {
		return nil, fmt.Errorf("write direct request: %w", err)
	}
	ack := make([]byte, 1)
	if _, err := io.ReadFull(stream, ack); err != nil {
		return nil, fmt.Errorf("read direct ack: %w", err)
	}
	if ack[0] != directpath.AckSupported {
		return nil, directpath.ErrUnsupported
	}
	offerer, offer, err := directpath.NewOfferer(ctx)
	if err != nil {
		return nil, err
	}
	if err := directpath.WriteBlob(stream, []byte(offer)); err != nil {
		offerer.Abort()
		return nil, err
	}
	answer, err := directpath.ReadBlob(stream)
	if err != nil || len(answer) == 0 {
		offerer.Abort()
		return nil, fmt.Errorf("no direct answer: %w", err)
	}
	_ = stream.SetDeadline(time.Time{})
	return offerer.Finish(ctx, string(answer))
}

func (c *Client) bringUpLink(
	ctx context.Context,
	linkName, transportName, carrierName, roomURL string,
	cancel context.CancelFunc,
	dnsServer, socksProxyAddr string,
	socksProxyPort int,
	videoWidth, videoHeight, videoFPS int,
	videoBitrate, videoHW string,
	videoQRSize int,
	videoQRRecovery string,
	videoCodec string,
	videoTileModule, videoTileRS int,
	vp8FPS, vp8BatchSize int,
	seiFPS, seiBatchSize, seiFragmentSize, seiAckTimeoutMS int,
) error {
	ln, err := link.New(ctx, linkName, link.Config{
		Transport:       transportName,
		Carrier:         carrierName,
		RoomURL:         roomURL,
		ClientID:        c.clientID,
		Name:            names.Generate(),
		OnData:          c.onData,
		DNSServer:       dnsServer,
		ProxyAddr:       socksProxyAddr,
		ProxyPort:       socksProxyPort,
		VideoWidth:      videoWidth,
		VideoHeight:     videoHeight,
		VideoFPS:        videoFPS,
		VideoBitrate:    videoBitrate,
		VideoHW:         videoHW,
		VideoQRSize:     videoQRSize,
		VideoQRRecovery: videoQRRecovery,
		VideoCodec:      videoCodec,
		VideoTileModule: videoTileModule,
		VideoTileRS:     videoTileRS,
		VP8FPS:          vp8FPS,
		VP8BatchSize:    vp8BatchSize,
		SEIFPS:          seiFPS,
		SEIBatchSize:    seiBatchSize,
		SEIFragmentSize: seiFragmentSize,
		SEIAckTimeoutMS: seiAckTimeoutMS,
	})
	if err != nil {
		return fmt.Errorf("failed to create link: %w", err)
	}
	c.ln = ln

	ln.SetEndedCallback(func(reason string) {
		logger.Infof("Client link reported conference end: %s", reason)
		cancel()
	})
	ln.SetReconnectCallback(func() { c.handleReconnect() })
	if b, ok := ln.(transport.BusyNotifier); ok {
		b.SetBusyCallback(func() {
			logger.Infof("Client: the access key is in use on another device")
			c.keyInUse.Store(true)
			cancel()
		})
	}

	if err := ln.Connect(ctx); err != nil {
		return fmt.Errorf("failed to connect link: %w", err)
	}

	c.reconnectMu.Lock()
	var sessionErr error
	if c.session == nil {
		sessionErr = c.installSession()
	}
	c.reconnectMu.Unlock()
	if sessionErr != nil {
		return sessionErr
	}

	go ln.WatchConnection(ctx)
	return nil
}

// smuxConfig returns the tuned smux config used on both ends.
func smuxConfig() *smux.Config {
	cfg := smux.DefaultConfig()
	cfg.Version = 2
	cfg.KeepAliveDisabled = true
	cfg.MaxFrameSize = 8192
	cfg.MaxReceiveBuffer = 16 * 1024 * 1024
	cfg.MaxStreamBuffer = 1024 * 1024
	cfg.KeepAliveInterval = 10 * time.Second
	cfg.KeepAliveTimeout = 60 * time.Second
	return cfg
}

// installSession is called with reconnectMu held.
func (c *Client) installSession() error {
	conn := muxconn.New(c.ln, c.cipher)
	sess, err := smux.Client(conn, smuxConfig())
	if err != nil {
		_ = conn.Close()
		return fmt.Errorf("smux client: %w", err)
	}
	c.sessMu.Lock()
	if c.session != nil {
		_ = c.session.Close()
	}
	c.conn = conn
	c.session = sess
	if c.sessionChanged != nil {
		close(c.sessionChanged)
	}
	c.sessionChanged = make(chan struct{})
	c.sessMu.Unlock()
	return nil
}

func (c *Client) handleReconnect() {
	c.reconnectMu.Lock()
	defer c.reconnectMu.Unlock()
	if c.shuttingDown {
		return
	}

	logger.Infof("client link reconnect - reinstalling smux session")
	if err := c.installSession(); err != nil {
		logger.Warnf("smux re-init failed: %v", err)
	}
}

func (c *Client) shutdown() {
	c.reconnectMu.Lock()
	c.shuttingDown = true
	c.sessMu.Lock()
	if c.session != nil {
		_ = c.session.Close()
	} else if c.conn != nil {
		_ = c.conn.Close()
	}
	c.sessMu.Unlock()
	c.reconnectMu.Unlock()
	if c.ln != nil {
		_ = c.ln.Close()
	}
}

func setupCipher(keyHex string) (*crypto.Cipher, error) {
	key, err := hex.DecodeString(keyHex)
	if err != nil {
		return nil, fmt.Errorf("failed to decode key: %w", err)
	}
	if len(key) != 32 {
		return nil, fmt.Errorf("%w: got %d", ErrKeySize, len(key))
	}

	cipher, err := crypto.NewCipher(string(key))
	if err != nil {
		return nil, fmt.Errorf("failed to create cipher: %w", err)
	}
	return cipher, nil
}

func (c *Client) onData(data []byte) {
	c.sessMu.RLock()
	conn := c.conn
	c.sessMu.RUnlock()
	if conn != nil {
		conn.Push(data)
	}
}

func (c *Client) acceptLoop(ctx context.Context, ln net.Listener) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			select {
			case <-ctx.Done():
				return
			default:
				logger.Warnf("Accept error: %v", err)
				continue
			}
		}
		go c.handleSocks5(ctx, conn)
	}
}

func (c *Client) handleSocks5(_ context.Context, conn net.Conn) {
	defer func() { _ = conn.Close() }()

	if err := c.socks5Handshake(conn); err != nil {
		return
	}

	targetAddr, targetPort, command, err := c.socks5Request(conn)
	if err != nil {
		return
	}

	if command == 3 {
		c.handleUDPAssociate(conn)
		return
	}

	allowedRouterTarget := isSyntheticIPv4Address(targetAddr) || isConfiguredDNSTarget(c.dnsServer, targetAddr, targetPort) || lanaccess.Contains(targetAddr)
	if !allowBlockedEgressTargets() && isBlockedEgressTarget(targetAddr) && !allowedRouterTarget {
		logger.Infof("reject non-public egress target locally: %s:%d", targetAddr, targetPort)
		_, _ = conn.Write(replyHostUnreachable())
		return
	}
	if serveConnectivityProbeLocally(conn, targetAddr, targetPort) {
		logger.Debugf("served connectivity probe locally: %s:%d", targetAddr, targetPort)
		return
	}

	c.sessMu.RLock()
	sess := c.session
	c.sessMu.RUnlock()
	if sess == nil || sess.IsClosed() {
		_, _ = conn.Write(replyHostUnreachable())
		return
	}

	c.tunnel(conn, sess, targetAddr, targetPort)
}

func (c *Client) tunnel(conn net.Conn, sess *smux.Session, targetAddr string, targetPort int) {
	stream, err := sess.OpenStream()
	if err != nil {
		logger.Warnf("OpenStream failed: %v", err)
		_, _ = conn.Write(replyHostUnreachable())
		return
	}
	defer func() { _ = stream.Close() }()

	logger.Infof("sid=%d tunnel to %s:%d", stream.ID(), targetAddr, targetPort)

	if err := c.sendConnectRequest(stream, targetAddr, targetPort); err != nil {
		logger.Warnf("sid=%d connect failed: %v", stream.ID(), err)
		_, _ = conn.Write(replyHostUnreachable())
		return
	}

	if _, err := conn.Write(replySuccess()); err != nil {
		return
	}

	go func() {
		_, _ = io.Copy(stream, conn)
		_ = stream.CloseWrite()
	}()
	_, _ = io.Copy(conn, stream)
}

func (c *Client) sendConnectRequest(stream *smux.Stream, targetAddr string, targetPort int) error {
	connectReq, err := json.Marshal(map[string]any{
		"cmd":      "connect",
		"clientId": c.clientID,
		"addr":     targetAddr,
		"port":     targetPort,
	})
	if err != nil {
		return fmt.Errorf("sid=%d marshal connect req: %w", stream.ID(), err)
	}

	_ = stream.SetWriteDeadline(time.Now().Add(10 * time.Second))
	if _, err := stream.Write(connectReq); err != nil {
		return fmt.Errorf("sid=%d write connect req: %w", stream.ID(), err)
	}
	_ = stream.SetWriteDeadline(time.Time{})

	ack := make([]byte, 1)
	_ = stream.SetReadDeadline(time.Now().Add(15 * time.Second))
	_, err = io.ReadFull(stream, ack)
	_ = stream.SetReadDeadline(time.Time{})
	if err != nil {
		return fmt.Errorf("sid=%d: %w (read_err=%v ack=%v)", stream.ID(), ErrRemoteNotReady, err, ack)
	}
	if ack[0] != 0x00 {
		return fmt.Errorf("%w: remote rejected target (ack=%d)", ErrRemoteNotReady, ack[0])
	}
	return nil
}

func (c *Client) socks5Handshake(conn net.Conn) error {
	buf := make([]byte, 2)
	if _, err := io.ReadFull(conn, buf); err != nil {
		return fmt.Errorf("read socks5 header: %w", err)
	}
	if buf[0] != 5 {
		return fmt.Errorf("%w: %d", ErrInvalidSOCKSVersion, buf[0])
	}
	methods := make([]byte, buf[1])
	if _, err := io.ReadFull(conn, methods); err != nil {
		return fmt.Errorf("read socks5 methods: %w", err)
	}

	if c.socksUser != "" {
		// RFC 1929: method 0x02 = username/password auth.
		if _, err := conn.Write([]byte{5, 2}); err != nil {
			return fmt.Errorf("write socks5 auth method: %w", err)
		}
		if err := c.socks5UserPassAuth(conn); err != nil {
			return err
		}
		return nil
	}

	if _, err := conn.Write([]byte{5, 0}); err != nil {
		return fmt.Errorf("write socks5 auth: %w", err)
	}
	return nil
}

func (c *Client) socks5UserPassAuth(conn net.Conn) error {
	header := make([]byte, 2)
	if _, err := io.ReadFull(conn, header); err != nil {
		return fmt.Errorf("read socks5 auth header: %w", err)
	}
	if header[0] != 0x01 {
		return fmt.Errorf("%w: expected auth version 1, got %d", ErrInvalidSOCKSVersion, header[0])
	}
	ulen := int(header[1])
	userBuf := make([]byte, ulen)
	if _, err := io.ReadFull(conn, userBuf); err != nil {
		return fmt.Errorf("read socks5 username: %w", err)
	}
	plenBuf := make([]byte, 1)
	if _, err := io.ReadFull(conn, plenBuf); err != nil {
		return fmt.Errorf("read socks5 plen: %w", err)
	}

	plen := int(plenBuf[0])
	passBuf := make([]byte, plen)
	if _, err := io.ReadFull(conn, passBuf); err != nil {
		return fmt.Errorf("read socks5 password: %w", err)
	}

	if string(userBuf) != c.socksUser || string(passBuf) != c.socksPass {
		_, _ = conn.Write([]byte{0x01, 0x01})
		return ErrSOCKSAuthFailed
	}

	if _, err := conn.Write([]byte{0x01, 0x00}); err != nil {
		return fmt.Errorf("write socks5 auth success: %w", err)
	}

	return nil
}

func (c *Client) socks5Request(conn net.Conn) (string, int, byte, error) {
	header := make([]byte, 4)
	if _, err := io.ReadFull(conn, header); err != nil {
		return "", 0, 0, fmt.Errorf("read socks5 request: %w", err)
	}
	if header[1] != 1 && header[1] != 3 {
		return "", 0, 0, fmt.Errorf("%w: %d", ErrUnsupportedSOCKSCommand, header[1])
	}

	// The UDP ASSOCIATE address is a client hint, not a destination.
	// sing-box may send [::] even for an IPv4 relay. Keep IPv6 CONNECT
	// and datagram target handling unchanged.
	if header[1] == 3 && header[3] == 4 {
		var hint [net.IPv6len + 2]byte
		if _, err := io.ReadFull(conn, hint[:]); err != nil {
			return "", 0, 0, fmt.Errorf("read socks5 UDP IPv6 hint: %w", err)
		}
		return net.IP(hint[:net.IPv6len]).String(), int(binary.BigEndian.Uint16(hint[net.IPv6len:])), header[1], nil
	}

	addr, err := c.readSocks5Addr(conn, header[3])
	if err != nil {
		return "", 0, 0, err
	}

	portBuf := make([]byte, 2)
	if _, err := io.ReadFull(conn, portBuf); err != nil {
		return "", 0, 0, fmt.Errorf("read socks5 port: %w", err)
	}
	port := int(binary.BigEndian.Uint16(portBuf))

	return addr, port, header[1], nil
}

func (c *Client) readSocks5Addr(conn net.Conn, addrType byte) (string, error) {
	switch addrType {
	case 1: // IPv4
		buf := make([]byte, 4)
		if _, err := io.ReadFull(conn, buf); err != nil {
			return "", fmt.Errorf("read socks5 ipv4: %w", err)
		}
		return net.IP(buf).String(), nil
	case 3: // Domain
		lenBuf := make([]byte, 1)
		if _, err := io.ReadFull(conn, lenBuf); err != nil {
			return "", fmt.Errorf("read socks5 domain len: %w", err)
		}
		buf := make([]byte, lenBuf[0])
		if _, err := io.ReadFull(conn, buf); err != nil {
			return "", fmt.Errorf("read socks5 domain: %w", err)
		}
		return string(buf), nil
	default:
		return "", fmt.Errorf("%w: %d", ErrUnsupportedAddressType, addrType)
	}
}

func replySuccess() []byte {
	return []byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0}
}

func replyHostUnreachable() []byte {
	return []byte{5, 4, 0, 1, 0, 0, 0, 0, 0, 0}
}
