package destguard

import (
	"errors"
	"net"
	"testing"

	"github.com/stretchr/testify/assert"
)

type resolverFunc func(host string) (net.IP, error)

func (f resolverFunc) Resolve(host string) (net.IP, error) { return f(host) }

type stubConn struct{ net.Conn }

func TestIsBlocked(t *testing.T) {
	tests := []struct {
		ip      string
		blocked bool
	}{
		{"127.0.0.1", true},
		{"127.255.0.9", true},
		{"10.1.2.3", true},
		{"172.16.0.1", true},
		{"172.31.255.255", true},
		{"192.168.1.1", true},
		{"169.254.169.254", true},
		{"100.64.0.1", true},
		{"0.0.0.0", true},
		{"224.0.0.1", true},
		{"255.255.255.255", true},
		{"::1", true},
		{"::", true},
		{"fe80::1", true},
		{"fd00:ec2::254", true},
		{"ff02::1", true},
		{"::ffff:127.0.0.1", true},
		{"::ffff:169.254.169.254", true},
		{"64:ff9b::7f00:1", true},
		{"64:ff9b::a9fe:a9fe", true},
		{"8.8.8.8", false},
		{"1.1.1.1", false},
		{"172.32.0.1", false},
		{"2606:4700:4700::1111", false},
		{"::ffff:8.8.8.8", false},
		{"64:ff9b::808:808", false},
	}

	for _, tt := range tests {
		t.Run(tt.ip, func(t *testing.T) {
			assert.Equal(t, tt.blocked, IsBlocked(net.ParseIP(tt.ip)))
		})
	}
}

func TestIsBlocked_InvalidIP(t *testing.T) {
	assert.True(t, IsBlocked(nil))
	assert.True(t, IsBlocked(net.IP{1, 2, 3}))
}

func TestGuardWrap(t *testing.T) {
	var dialed string
	base := func(network, addr string) (net.Conn, error) {
		dialed = addr
		return &stubConn{}, nil
	}

	res := resolverFunc(func(host string) (net.IP, error) {
		switch host {
		case "public.example":
			return net.ParseIP("93.184.216.34"), nil
		case "internal.example":
			return net.ParseIP("169.254.169.254"), nil
		}
		return nil, errors.New("not found")
	})

	t.Run("blocks literal private IP", func(t *testing.T) {
		dialed = ""
		g := &Guard{Resolver: res, ResolveHostnames: true}
		_, err := g.Wrap(base)("tcp", "127.0.0.1:9090")
		assert.ErrorIs(t, err, ErrBlockedDestination)
		assert.Empty(t, dialed)
	})

	t.Run("blocks literal IPv6 loopback", func(t *testing.T) {
		dialed = ""
		g := &Guard{Resolver: res, ResolveHostnames: false}
		_, err := g.Wrap(base)("tcp", "[::1]:80")
		assert.ErrorIs(t, err, ErrBlockedDestination)
		assert.Empty(t, dialed)
	})

	t.Run("allows literal public IP unchanged", func(t *testing.T) {
		g := &Guard{Resolver: res, ResolveHostnames: true}
		conn, err := g.Wrap(base)("tcp", "8.8.8.8:53")
		assert.NoError(t, err)
		assert.NotNil(t, conn)
		assert.Equal(t, "8.8.8.8:53", dialed)
	})

	t.Run("blocks hostname resolving to metadata IP", func(t *testing.T) {
		dialed = ""
		g := &Guard{Resolver: res, ResolveHostnames: true}
		_, err := g.Wrap(base)("tcp", "internal.example:80")
		assert.ErrorIs(t, err, ErrBlockedDestination)
		assert.Empty(t, dialed)
	})

	t.Run("dials the checked IP for public hostnames", func(t *testing.T) {
		g := &Guard{Resolver: res, ResolveHostnames: true}
		_, err := g.Wrap(base)("tcp", "public.example:443")
		assert.NoError(t, err)
		assert.Equal(t, "93.184.216.34:443", dialed)
	})

	t.Run("passes hostnames through when resolution is disabled", func(t *testing.T) {
		g := &Guard{Resolver: res, ResolveHostnames: false}
		_, err := g.Wrap(base)("tcp", "internal.example:80")
		assert.NoError(t, err)
		assert.Equal(t, "internal.example:80", dialed)
	})

	t.Run("returns resolver errors", func(t *testing.T) {
		dialed = ""
		g := &Guard{Resolver: res, ResolveHostnames: true}
		_, err := g.Wrap(base)("tcp", "missing.example:80")
		assert.Error(t, err)
		assert.NotErrorIs(t, err, ErrBlockedDestination)
		assert.Empty(t, dialed)
	})

	t.Run("rejects addresses without a port", func(t *testing.T) {
		g := &Guard{Resolver: res, ResolveHostnames: true}
		_, err := g.Wrap(base)("tcp", "public.example")
		assert.Error(t, err)
	})

	t.Run("uses the default resolver when none is set", func(t *testing.T) {
		dialed = ""
		g := &Guard{ResolveHostnames: true}
		_, err := g.Wrap(base)("tcp", "localhost:80")
		assert.ErrorIs(t, err, ErrBlockedDestination)
		assert.Empty(t, dialed)
	})
}
