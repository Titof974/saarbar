package fetch

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"syscall"
	"time"
)

// ErrInside is what a connection to an address of this network or this machine is refused
// with, where only the outside may be reached.
var ErrInside = errors.New("the address is of this network or of this machine")

// sharedAddresses are the shared address space of RFC 6598, which netip does not call
// private and which an operator's own network may use.
var sharedAddresses = netip.MustParsePrefix("100.64.0.0/10")

// reserved are the networks kept for no site's use that netip has no word for: this network,
// the protocols' own, the benchmarks', the future's, and in IPv6 a network's own NAT64
// prefix, Teredo's and the site-local addresses of old.
var reserved = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"), netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("64:ff9b:1::/48"), netip.MustParsePrefix("2001::/32"), netip.MustParsePrefix("fec0::/10"),
}

// embedding are the IPv6 networks whose addresses each stand for an IPv4 one, and the byte it
// starts at: NAT64's, by which a network of IPv6 alone reaches every IPv4 site, 6to4's, and
// the IPv4-compatible addresses.
var embedding = []struct {
	prefix netip.Prefix
	at     int
}{{netip.MustParsePrefix("64:ff9b::/96"), 12}, {netip.MustParsePrefix("2002::/16"), 2}, {netip.MustParsePrefix("::/96"), 12}}

// reached is the address a connection to addr ends at: the IPv4 one it stands for, where it
// stands for one, which a translator on the way hands the connection to.
func reached(addr netip.Addr) netip.Addr {
	ip := addr.Unmap().WithZone("")
	if !ip.Is6() || ip.IsUnspecified() || ip.IsLoopback() {
		return ip
	}
	for _, e := range embedding {
		if e.prefix.Contains(ip) {
			b := ip.As16()
			return netip.AddrFrom4([4]byte(b[e.at : e.at+4]))
		}
	}
	return ip
}

// RefuseInside stops a connection before it opens when it is about to go to an address of
// this network or of this machine.  It sees the address the connection goes to, so what a
// name resolved to, however it did, cannot pass it by.  It is a net.Dialer's Control.
func RefuseInside(_, address string, _ syscall.RawConn) error {
	to, err := netip.ParseAddrPort(address)
	if err != nil {
		return ErrInside
	}
	if Inside(to.Addr()) {
		return ErrInside
	}
	return nil
}

// Inside reports whether an address is of this network or of this machine, which only the
// outside may not reach: loopback, private, link-local, multicast, unspecified, or of the
// shared address space.
func Inside(addr netip.Addr) bool {
	ip := reached(addr)
	if slices.ContainsFunc(reserved, func(p netip.Prefix) bool { return p.Contains(ip) }) {
		return true
	}
	return ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsInterfaceLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() || sharedAddresses.Contains(ip)
}

// Outward is a transport that reaches only addresses outside this network and this
// machine, for an address someone typed into the dashboard: whoever may add one should not
// thereby read what the server alone reaches, such as a cloud's metadata service.  It goes
// through no proxy, whatever the environment names, so that the check of each connection
// is the last word.
func Outward() *http.Transport {
	dialer := &net.Dialer{Timeout: 30 * time.Second, Control: RefuseInside}
	return &http.Transport{Proxy: nil, DialContext: dialer.DialContext, ForceAttemptHTTP2: true,
		TLSHandshakeTimeout: 10 * time.Second, IdleConnTimeout: 90 * time.Second}
}

// OutwardBut is Outward, except that a connection to one of the addresses given, each a
// host:port as a request dials it before its name is resolved, may go inside.  It is for a
// service on the server's own network that whoever runs the server names: an address
// someone else gives, or one such a service redirects to, is still held to the outside.
func OutwardBut(inside ...string) *http.Transport {
	t := Outward()
	if len(inside) == 0 {
		return t
	}
	allowed := make(map[string]bool, len(inside))
	for _, a := range inside {
		allowed[strings.ToLower(a)] = true
	}
	outward := t.DialContext
	direct := (&net.Dialer{Timeout: 30 * time.Second}).DialContext
	t.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		if allowed[strings.ToLower(address)] {
			return direct(ctx, network, address)
		}
		return outward(ctx, network, address)
	}
	return t
}
