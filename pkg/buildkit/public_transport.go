package buildkit

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"sync"
	"syscall"
	"time"
)

// Anonymous lookups follow references chosen by whoever pushed the image.
// Without credentials a registry still serves anything it does not protect,
// and a registry on the patching host's own network may protect nothing,
// relying on that network instead. Anonymous lookups therefore connect only to
// publicly routable addresses, so they reach only content that is public.

var errNonPublicAddress = errors.New("address is not publicly routable")

// anonymousAddressAllowed reports whether an anonymous lookup may connect to
// addr. Tests replace it to serve registries on the loopback interface.
var anonymousAddressAllowed = publiclyRoutable

// lookupNetIP resolves registry hosts for proxied anonymous lookups.
var lookupNetIP = net.DefaultResolver.LookupNetIP

// nonPublicPrefixes are special-purpose ranges that Go does not already
// classify as private, loopback, link-local, multicast or unspecified, but
// that do not reach the public internet or may reach internal hosts.
var nonPublicPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),       // this network
	netip.MustParsePrefix("100.64.0.0/10"),   // shared address space
	netip.MustParsePrefix("192.0.0.0/24"),    // IETF protocol assignments
	netip.MustParsePrefix("192.0.2.0/24"),    // documentation
	netip.MustParsePrefix("198.18.0.0/15"),   // benchmarking
	netip.MustParsePrefix("198.51.100.0/24"), // documentation
	netip.MustParsePrefix("203.0.113.0/24"),  // documentation
	netip.MustParsePrefix("240.0.0.0/4"),     // reserved, including broadcast
	netip.MustParsePrefix("::/96"),           // IPv4-compatible
	netip.MustParsePrefix("64:ff9b:1::/48"),  // local-use IPv4/IPv6 translation
	netip.MustParsePrefix("100::/64"),        // discard
	netip.MustParsePrefix("2001::/32"),       // Teredo
	netip.MustParsePrefix("2001:db8::/32"),   // documentation
	netip.MustParsePrefix("fec0::/10"),       // site-local
}

var (
	nat64Prefix = netip.MustParsePrefix("64:ff9b::/96")
	sixToFour   = netip.MustParsePrefix("2002::/16")
)

// publiclyRoutable reports whether addr is a global unicast address outside
// the private, shared, reserved and local ranges. An address that embeds an
// IPv4 address, through NAT64 or 6to4, is judged by that IPv4 address.
func publiclyRoutable(addr netip.Addr) bool {
	// Prefix.Contains never matches an address with a zone, which would let a
	// zoned address skip the range checks. A public address needs no zone.
	if addr.Zone() != "" {
		return false
	}
	addr = addr.Unmap()
	if addr.Is6() {
		bytes := addr.As16()
		switch {
		case nat64Prefix.Contains(addr):
			return publiclyRoutable(netip.AddrFrom4([4]byte(bytes[12:16])))
		case sixToFour.Contains(addr):
			return publiclyRoutable(netip.AddrFrom4([4]byte(bytes[2:6])))
		}
	}
	if !addr.IsValid() || !addr.IsGlobalUnicast() || addr.IsPrivate() {
		return false
	}
	for _, prefix := range nonPublicPrefixes {
		if prefix.Contains(addr) {
			return false
		}
	}
	return true
}

// anonymousTransport returns the transport for anonymous lookups.
var anonymousTransport = sync.OnceValue(func() http.RoundTripper {
	return newPublicOnlyTransport(http.ProxyFromEnvironment, nil)
})

// publicOnlyTransport connects only to allowed addresses. A direct connection
// is checked against the address actually dialed, which also covers redirects,
// names that resolve to internal addresses and DNS rebinding. Through a proxy
// only the proxy is dialed, and the proxy would resolve a name again, so the
// target is resolved and checked here and the proxy is asked to tunnel to that
// address, with the original host kept for the Host header and TLS server
// name. Plain HTTP cannot be pinned that way and is refused through a proxy.
type publicOnlyTransport struct {
	base   *http.Transport
	direct *http.Transport
	proxy  func(*http.Request) (*url.URL, error)

	mu      sync.Mutex
	proxied map[proxiedKey]*http.Transport
}

type proxiedKey struct {
	proxy, serverName string
}

// newPublicOnlyTransport returns a publicOnlyTransport using proxy to select
// a proxy for each request, built from base or, if nil, the default transport.
func newPublicOnlyTransport(proxy func(*http.Request) (*url.URL, error), base *http.Transport) *publicOnlyTransport {
	if base == nil {
		var ok bool
		if base, ok = http.DefaultTransport.(*http.Transport); !ok {
			base = &http.Transport{}
		}
	}
	base = base.Clone()
	base.Proxy = nil
	dialer := &net.Dialer{
		Timeout:   30 * time.Second,
		KeepAlive: 30 * time.Second,
		Control: func(_, address string, _ syscall.RawConn) error {
			addrPort, err := netip.ParseAddrPort(address)
			if err != nil || !anonymousAddressAllowed(addrPort.Addr()) {
				return errNonPublicAddress
			}
			return nil
		},
	}
	direct := base.Clone()
	direct.DialContext = dialer.DialContext
	return &publicOnlyTransport{base: base, direct: direct, proxy: proxy, proxied: map[proxiedKey]*http.Transport{}}
}

func (t *publicOnlyTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	proxyURL, err := t.proxy(req)
	if err != nil {
		return nil, err
	}
	if proxyURL == nil {
		return t.direct.RoundTrip(req)
	}
	// A plain HTTP request names its target in the request line, which Go
	// writes from the Host header, so the proxy would resolve the name again.
	// Only a tunneled HTTPS request can be sent to the checked address.
	if req.URL.Scheme != "https" {
		return nil, errNonPublicAddress
	}
	host := req.URL.Hostname()
	addr, err := publicAddress(req.Context(), host)
	if err != nil {
		return nil, err
	}
	port := req.URL.Port()
	if port == "" {
		port = "443"
	}
	pinned := req.Clone(req.Context())
	pinned.URL.Host = net.JoinHostPort(addr.String(), port)
	if pinned.Host == "" {
		pinned.Host = req.URL.Host
	}
	resp, err := t.proxiedTransport(proxyURL, host).RoundTrip(pinned)
	if resp != nil {
		resp.Request = req
	}
	return resp, err
}

// proxiedTransport returns a transport that sends every request through
// proxyURL and verifies TLS certificates for serverName.
func (t *publicOnlyTransport) proxiedTransport(proxyURL *url.URL, serverName string) *http.Transport {
	key := proxiedKey{proxy: proxyURL.String(), serverName: serverName}
	t.mu.Lock()
	defer t.mu.Unlock()
	if transport, ok := t.proxied[key]; ok {
		return transport
	}
	transport := t.base.Clone()
	// The transport is cached by the proxy's URL, so it keeps its own copy.
	fixed := *proxyURL
	transport.Proxy = http.ProxyURL(&fixed)
	if transport.TLSClientConfig == nil {
		transport.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	}
	transport.TLSClientConfig.ServerName = serverName
	t.proxied[key] = transport
	return transport
}

// publicAddress resolves host and returns its first address, requiring every
// address it resolves to be allowed.
func publicAddress(ctx context.Context, host string) (netip.Addr, error) {
	if addr, err := netip.ParseAddr(host); err == nil {
		if !anonymousAddressAllowed(addr) {
			return netip.Addr{}, errNonPublicAddress
		}
		return addr, nil
	}
	addrs, err := lookupNetIP(ctx, "ip", host)
	if err != nil {
		return netip.Addr{}, fmt.Errorf("resolve registry host: %w", err)
	}
	if len(addrs) == 0 {
		return netip.Addr{}, errNonPublicAddress
	}
	for _, addr := range addrs {
		if !anonymousAddressAllowed(addr) {
			return netip.Addr{}, errNonPublicAddress
		}
	}
	return addrs[0].Unmap(), nil
}
