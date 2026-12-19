package fetch

import (
	"errors"
	"testing"
)

// An IPv6 address that stands for an IPv4 one is judged by it, since a translator on the way
// hands the connection to that one; and what is kept for no one's use is not outside.
func TestAnAddressIsJudgedByTheOneItStandsFor(t *testing.T) {
	for _, inside := range []string{
		"[64:ff9b::a9fe:a9fe]:80", "[64:ff9b::7f00:1]:80", "[64:ff9b::a00:1]:80", // NAT64
		"[2002:a9fe:a9fe::1]:80", "[2002:c0a8:101::1]:80", // 6to4
		"[::127.0.0.1]:80", "[::169.254.169.254]:80", // IPv4-compatible
		"[64:ff9b:1::1]:80", "[2001::1]:80", "[fec0::1]:80", "[fe80::1%eth0]:80",
		"0.1.2.3:80", "192.0.0.8:80", "198.18.0.1:80", "240.0.0.1:80", "255.255.255.255:80",
	} {
		if err := RefuseInside("tcp", inside, nil); !errors.Is(err, ErrInside) {
			t.Errorf("RefuseInside(%s) = %v", inside, err)
		}
	}
	// A network of IPv6 alone reaches every IPv4 site by NAT64.
	for _, outside := range []string{"[64:ff9b::808:808]:443", "[2002:808:808::1]:443", "[2606:4700::1111]:443", "198.20.0.1:443"} {
		if err := RefuseInside("tcp", outside, nil); err != nil {
			t.Errorf("RefuseInside(%s) = %v", outside, err)
		}
	}
	for _, metadata := range []string{"[64:ff9b::a9fe:a9fe]:80", "[2002:a9fe:a9fe::1]:80", "[64:ff9b::6464:64c8]:80", "[::ffff:169.254.169.254]:80"} {
		if err := RefuseLinkLocal("tcp", metadata, nil); !errors.Is(err, ErrLinkLocal) {
			t.Errorf("RefuseLinkLocal(%s) = %v", metadata, err)
		}
	}
	if err := RefuseLinkLocal("tcp", "[64:ff9b::a00:1]:80", nil); err != nil {
		t.Errorf("a service on the network, by NAT64 = %v", err)
	}
}
