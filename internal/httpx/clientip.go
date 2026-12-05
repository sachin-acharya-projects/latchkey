// Package httpx holds HTTP helpers shared by the API, the login pages and
// forward-auth.
package httpx

import (
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strings"
)

// Proxies decides which peers may set X-Forwarded-* headers.
type Proxies struct{ trusted []netip.Prefix }

// NewProxies parses trusted proxy CIDRs.
func NewProxies(cidrs []string) (*Proxies, error) {
	p := &Proxies{}
	for _, c := range cidrs {
		pre, err := netip.ParsePrefix(c)
		if err != nil {
			return nil, fmt.Errorf("trusted proxy %q: %w", c, err)
		}
		p.trusted = append(p.trusted, pre)
	}
	return p, nil
}

// Trusted reports whether a is a trusted proxy.
func (p *Proxies) Trusted(a netip.Addr) bool {
	for _, pre := range p.trusted {
		if pre.Contains(a) {
			return true
		}
	}
	return false
}

// Peer returns the direct peer address.
func Peer(r *http.Request) netip.Addr {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	a, err := netip.ParseAddr(host)
	if err != nil {
		return netip.Addr{}
	}
	return a.Unmap()
}

// FromProxy reports whether the request came through a trusted proxy.
func (p *Proxies) FromProxy(r *http.Request) bool { return p.Trusted(Peer(r)) }

// ClientIP returns the caller's address. X-Forwarded-For is believed only
// when the direct peer is a trusted proxy; the right-most address that is
// not itself a trusted proxy is the client.
func (p *Proxies) ClientIP(r *http.Request) netip.Addr {
	peer := Peer(r)
	if !peer.IsValid() || !p.Trusted(peer) {
		return peer
	}
	hops := strings.Split(r.Header.Get("X-Forwarded-For"), ",")
	for i := len(hops) - 1; i >= 0; i-- {
		a, err := netip.ParseAddr(strings.TrimSpace(hops[i]))
		if err != nil {
			break
		}
		a = a.Unmap()
		if !p.Trusted(a) {
			return a
		}
		peer = a
	}
	return peer
}

// Forwarded returns X-Forwarded-{Proto,Host,Uri,Method} when the request
// came through a trusted proxy; ok is false otherwise.
func (p *Proxies) Forwarded(r *http.Request) (proto, host, uri, method string, ok bool) {
	if !p.FromProxy(r) {
		return "", "", "", "", false
	}
	h := r.Header
	return h.Get("X-Forwarded-Proto"), h.Get("X-Forwarded-Host"), h.Get("X-Forwarded-Uri"), h.Get("X-Forwarded-Method"), true
}
