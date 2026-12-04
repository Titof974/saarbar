package main

import (
	"net/netip"
	"net/url"

	"github.com/canarytech-io/saarbar/internal/config"
	"github.com/canarytech-io/saarbar/internal/httpapi"
)

// publicOf builds the public listener's settings from the configuration, which has checked
// them already.
func publicOf(cfg *config.Config) (*httpapi.Public, error) {
	u, err := url.Parse(cfg.Public.URL)
	if err != nil {
		return nil, err
	}
	p := &httpapi.Public{URL: u}
	for _, proxy := range cfg.Public.TrustedProxies {
		prefix, err := netip.ParsePrefix(proxy)
		if err != nil {
			addr, err := netip.ParseAddr(proxy)
			if err != nil {
				return nil, err
			}
			prefix = netip.PrefixFrom(addr, addr.BitLen())
		}
		p.Proxies = append(p.Proxies, prefix.Masked())
	}
	for _, pr := range cfg.Auth.OIDC.Providers {
		p.Providers = append(p.Providers, &httpapi.Provider{
			Name: pr.Name, Label: pr.Label, Issuer: pr.Issuer,
			ClientID: pr.ClientID, ClientSecret: pr.ClientSecret,
			Scopes: pr.Scopes, Domains: pr.AllowedDomains,
			HostedDomain: pr.Issuer == config.GoogleIssuer,
		})
	}
	return p, nil
}
