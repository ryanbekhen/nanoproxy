// Package destguard blocks proxy connections to internal destinations
// (loopback, private, link-local, cloud metadata and other special-purpose
// ranges) so authenticated proxy users cannot reach services on the proxy
// host or its internal network (SSRF).
package destguard

import (
	"errors"
	"fmt"
	"net"
	"net/netip"

	"github.com/ryanbekhen/nanoproxy/pkg/resolver"
)

// ErrBlockedDestination is returned when a destination resolves to a
// blocked address range.
var ErrBlockedDestination = errors.New("destination address is not allowed")

// DialFunc matches the dial signature used by the proxy frontends.
type DialFunc func(network, addr string) (net.Conn, error)

var blockedPrefixes = mustPrefixes(
	"0.0.0.0/8",      // "this" network
	"10.0.0.0/8",     // RFC1918 private
	"100.64.0.0/10",  // carrier-grade NAT shared space
	"127.0.0.0/8",    // loopback
	"169.254.0.0/16", // link-local, includes cloud metadata 169.254.169.254
	"172.16.0.0/12",  // RFC1918 private
	"192.0.0.0/24",   // IETF protocol assignments
	"192.168.0.0/16", // RFC1918 private
	"198.18.0.0/15",  // benchmarking
	"224.0.0.0/4",    // multicast
	"240.0.0.0/4",    // reserved, includes broadcast
	"::/128",         // unspecified
	"::1/128",        // loopback
	"64:ff9b:1::/48", // local-use IPv4/IPv6 translation
	"fc00::/7",       // unique local
	"fe80::/10",      // link-local
	"ff00::/8",       // multicast
)

var nat64Prefix = netip.MustParsePrefix("64:ff9b::/96")

func mustPrefixes(cidrs ...string) []netip.Prefix {
	prefixes := make([]netip.Prefix, 0, len(cidrs))
	for _, cidr := range cidrs {
		prefixes = append(prefixes, netip.MustParsePrefix(cidr))
	}
	return prefixes
}

// IsBlocked reports whether ip falls in a blocked range. IPv4-mapped IPv6
// addresses are checked as IPv4. A nil or invalid IP is treated as blocked.
func IsBlocked(ip net.IP) bool {
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return true
	}
	addr = addr.Unmap()
	if nat64Prefix.Contains(addr) {
		// Check the IPv4 address embedded in a NAT64 address.
		b := addr.As16()
		addr = netip.AddrFrom4([4]byte{b[12], b[13], b[14], b[15]})
	}
	for _, prefix := range blockedPrefixes {
		if prefix.Contains(addr) {
			return true
		}
	}
	return false
}

// Guard wraps a dialer and refuses connections to blocked destinations.
type Guard struct {
	// Resolver resolves hostnames before checking them. The checked IP is
	// the one that gets dialed, so DNS rebinding between check and dial is
	// not possible.
	Resolver resolver.Resolver
	// ResolveHostnames controls whether hostnames are resolved locally. When
	// false (Tor mode, to avoid DNS leaks) only literal IPs are checked and
	// hostnames are passed to the underlying dialer unchanged.
	ResolveHostnames bool
}

// Wrap returns a DialFunc that checks the destination before calling dial.
func (g *Guard) Wrap(dial DialFunc) DialFunc {
	return func(network, addr string) (net.Conn, error) {
		target, err := g.checkedAddr(addr)
		if err != nil {
			return nil, err
		}
		return dial(network, target)
	}
}

func (g *Guard) checkedAddr(addr string) (string, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return "", fmt.Errorf("invalid destination %q: %w", addr, err)
	}

	if ip := net.ParseIP(host); ip != nil {
		if IsBlocked(ip) {
			return "", fmt.Errorf("%w: %s", ErrBlockedDestination, ip)
		}
		return addr, nil
	}

	if !g.ResolveHostnames {
		return addr, nil
	}

	res := g.Resolver
	if res == nil {
		res = &resolver.DNSResolver{}
	}
	ip, err := res.Resolve(host)
	if err != nil {
		return "", fmt.Errorf("resolve %q: %w", host, err)
	}
	if IsBlocked(ip) {
		return "", fmt.Errorf("%w: %s resolves to %s", ErrBlockedDestination, host, ip)
	}
	return net.JoinHostPort(ip.String(), port), nil
}
