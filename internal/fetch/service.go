package fetch

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"syscall"
	"time"
)

// ErrLinkLocal is what a connection to a service is refused with at an address where no
// such service is, and a cloud answers its machines with their credentials.
var ErrLinkLocal = fmt.Errorf("%w, link-local or a cloud's metadata service, where no such service is", ErrInside)

// metadataAddresses are where clouds serve a machine its metadata beside 169.254.169.254:
// Amazon's and Google's over IPv6, and Alibaba's.  None is link-local.
var metadataAddresses = []netip.Addr{netip.MustParseAddr("fd00:ec2::254"), netip.MustParseAddr("fd20:ce::254"),
	netip.MustParseAddr("100.100.100.200")}

// LinkLocal reports whether an address is one a service an admin names cannot be at:
// link-local, multicast, or a cloud's metadata service.
func LinkLocal(addr netip.Addr) bool {
	ip := reached(addr)
	return ip.IsLinkLocalUnicast() || ip.IsMulticast() || slices.Contains(metadataAddresses, ip)
}

// RefuseLinkLocal stops a connection before it opens when it is about to go to such an
// address, whatever name resolved to it.  It is a net.Dialer's Control.
func RefuseLinkLocal(_, address string, _ syscall.RawConn) error {
	to, err := netip.ParseAddrPort(address)
	if err != nil || LinkLocal(to.Addr()) {
		return ErrLinkLocal
	}
	return nil
}

// serviceTransport is shared, so that the clients made anew as the settings change keep
// using the connections already open.
var serviceTransport = &http.Transport{Proxy: nil, ForceAttemptHTTP2: true,
	DialContext:         (&net.Dialer{Timeout: 30 * time.Second, Control: RefuseLinkLocal}).DialContext,
	TLSHandshakeTimeout: 10 * time.Second, IdleConnTimeout: 90 * time.Second}

// ServiceClient is a client for a service an admin names on the settings page: a model
// provider, or another saarbar.  Such a service is often on this machine or its network,
// which Outward refuses, so only what no service is at is refused here.  Like Outward, it
// goes through no proxy, so that the check of each connection is the last word.  A timeout
// of zero leaves the time a request takes to its context.
func ServiceClient(timeout time.Duration) *http.Client {
	return &http.Client{Timeout: timeout, Transport: serviceTransport}
}

// CheckBase refuses an address that is not a service's: an http address that the service's
// paths are added to.  A query or a fragment, even an empty one, would swallow the path
// added and leave the one asked for to whoever gave the address.
func CheckBase(address string) error {
	u, err := url.Parse(address)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
		return fmt.Errorf("%q is not an http address", address)
	}
	if strings.ContainsAny(address, "?#") {
		return errors.New("the address ends before any ? or #: the server adds the path it asks for")
	}
	if ip, err := netip.ParseAddr(u.Hostname()); err == nil && LinkLocal(ip) {
		return ErrLinkLocal
	}
	return nil
}
