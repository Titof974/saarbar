package fetch

import (
	"errors"
	"net"
	"net/http"
	"net/netip"
	"syscall"
	"time"
)

// ErrInside is what a connection to an address of this network or this machine is refused
// with, where only the outside may be reached.
var ErrInside = errors.New("the address is of this network or of this machine")

// sharedAddresses are the shared address space of RFC 6598, which netip does not call
// private and which an operator's own network may use.
var sharedAddresses = netip.MustParsePrefix("100.64.0.0/10")

// RefuseInside stops a connection before it opens when it is about to go to an address of
// this network or of this machine.  It sees the address the connection goes to, so what a
// name resolved to, however it did, cannot pass it by.  It is a net.Dialer's Control.
func RefuseInside(_, address string, _ syscall.RawConn) error {
	to, err := netip.ParseAddrPort(address)
	if err != nil {
		return ErrInside
	}
	ip := to.Addr().Unmap()
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsInterfaceLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() || sharedAddresses.Contains(ip) {
		return ErrInside
	}
	return nil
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
