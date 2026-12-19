package fetch

import (
	"net"
	"net/http"
	"net/url"
	"strings"
)

// ScannerTransport is what the image's osv-scanner connects with: Outward, through the
// proxies the environment names, whose addresses it may reach.  A repository's pom.xml names
// the registries the scanner asks for its parent and its packages, so whoever may push to a
// branch could otherwise have it ask what the server alone reaches.  SAARBAR_SCANNER_INSIDE
// names the registries on the server's own network that it may ask, each a host:port,
// comma-separated.  The Dockerfile compiles this file and outward.go into the scanner, so
// neither imports more than the standard library.
func ScannerTransport(getenv func(string) string) *http.Transport {
	inside := strings.FieldsFunc(getenv("SAARBAR_SCANNER_INSIDE"), func(r rune) bool { return r == ',' || r == ' ' })
	for _, name := range []string{"HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"} {
		if a := proxyAddress(getenv(name)); a != "" {
			inside = append(inside, a)
		}
	}
	t := OutwardBut(inside...)
	t.Proxy = http.ProxyFromEnvironment
	return t
}

// proxyAddress is the host:port a proxy given as the environment does is dialled at, its
// scheme http unless it says another.
func proxyAddress(proxy string) string {
	if proxy == "" {
		return ""
	}
	if !strings.Contains(proxy, "://") {
		proxy = "http://" + proxy
	}
	u, err := url.Parse(proxy)
	if err != nil {
		return ""
	}
	port := u.Port()
	if port == "" {
		port = map[string]string{"http": "80", "https": "443", "socks5": "1080", "socks5h": "1080"}[u.Scheme]
	}
	return net.JoinHostPort(u.Hostname(), port)
}
