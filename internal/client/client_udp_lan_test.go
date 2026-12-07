package client

import (
	"bytes"
	"net/netip"
	"testing"
)

func TestUDPRelayAddresses(t *testing.T) {
	bind, peer, err := udpRelayAddresses("", "")
	if err != nil || bind.String() != "127.0.0.1" || peer.IsValid() {
		t.Fatalf("default relay = %s, %s, %v", bind, peer, err)
	}
	bind, peer, err = udpRelayAddresses("192.168.0.209", "192.168.0.191")
	if err != nil || bind.String() != "192.168.0.209" || peer.String() != "192.168.0.191" {
		t.Fatalf("LAN relay = %s, %s, %v", bind, peer, err)
	}
	if _, _, err := udpRelayAddresses("0.0.0.0", "192.168.0.191"); err == nil {
		t.Fatal("wildcard LAN bind was allowed")
	}
	if _, _, err := udpRelayAddresses("192.168.0.209", ""); err == nil {
		t.Fatal("LAN bind without a peer was allowed")
	}
}

func TestUDPAssociateAdvertisesRelayAddress(t *testing.T) {
	addr := netip.MustParseAddrPort("192.168.0.209:17909")
	want := []byte{5, 0, 0, 1, 192, 168, 0, 209, 0x45, 0xf5}
	if got := replyUDPAssociate(addr); !bytes.Equal(got, want) {
		t.Fatalf("reply = %v, want %v", got, want)
	}
}
