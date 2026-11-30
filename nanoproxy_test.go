package main

import (
	"errors"
	"net"
	"path/filepath"
	"testing"
	"time"

	"github.com/ryanbekhen/nanoproxy/pkg/config"
	"github.com/ryanbekhen/nanoproxy/pkg/credential"
	"github.com/ryanbekhen/nanoproxy/pkg/destguard"
	"github.com/ryanbekhen/nanoproxy/pkg/httpproxy"
	"github.com/ryanbekhen/nanoproxy/pkg/socks5"
)

func TestBuildCredentialStore_LoadsFromDatabase(t *testing.T) {
	t.Parallel()

	storePath := filepath.Join(t.TempDir(), "data.db")
	userStore := credential.NewBoltStore(storePath)

	persisted := credential.NewStaticCredentialStore()
	persisted.Add("db-user", "password")
	if err := userStore.Save(persisted.Snapshot()); err != nil {
		t.Fatalf("save persisted users: %v", err)
	}

	cfg := &config.Config{
		UserStorePath: storePath,
	}

	credentials, _, err := buildCredentialStore(cfg)
	if err != nil {
		t.Fatalf("buildCredentialStore returned error: %v", err)
	}
	if credentials == nil {
		t.Fatal("expected non-nil credentials")
	}

	if !credentials.Valid("db-user", "password") {
		t.Fatal("expected db-user to be valid from database")
	}
}

func TestBuildCredentialStore_NoAuthModeSkipsDatabase(t *testing.T) {
	t.Parallel()

	cfg := &config.Config{
		NoAuthMode:    true,
		UserStorePath: filepath.Join(t.TempDir(), "missing", "data.db"),
	}

	credentials, userStore, err := buildCredentialStore(cfg)
	if err != nil {
		t.Fatalf("buildCredentialStore returned error: %v", err)
	}
	if credentials == nil {
		t.Fatal("expected non-nil in-memory credentials in NO_AUTH_MODE")
	}
	if userStore != nil {
		t.Fatal("expected nil persistent user store in NO_AUTH_MODE")
	}
}

func TestProxyCredentialsForMode_NoAuthEnabled(t *testing.T) {
	t.Parallel()

	cfg := &config.Config{NoAuthMode: true}
	credentials := credential.NewStaticCredentialStore()
	credentials.Add("db-user", "password")

	selected := proxyCredentialsForMode(cfg, credentials)
	if selected != nil {
		t.Fatal("expected nil credentials in NO_AUTH_MODE")
	}
}

func TestProxyCredentialsForMode_NoAuthDisabled(t *testing.T) {
	t.Parallel()

	cfg := &config.Config{NoAuthMode: false}
	credentials := credential.NewStaticCredentialStore()
	credentials.Add("db-user", "password")

	selected := proxyCredentialsForMode(cfg, credentials)
	if selected == nil {
		t.Fatal("expected non-nil credentials when NO_AUTH_MODE is disabled")
	}
}

func TestAdminEnabledForMode_NoAuthEnabled(t *testing.T) {
	t.Parallel()

	cfg := &config.Config{NoAuthMode: true}
	if adminEnabledForMode(cfg) {
		t.Fatal("expected admin to be disabled when NO_AUTH_MODE is enabled")
	}
}

func TestAdminEnabledForMode_NoAuthDisabled(t *testing.T) {
	t.Parallel()

	cfg := &config.Config{NoAuthMode: false}
	if !adminEnabledForMode(cfg) {
		t.Fatal("expected admin to be enabled when NO_AUTH_MODE is disabled")
	}
}

func TestTrafficStoreForMode_NoAuthEnabled(t *testing.T) {
	t.Parallel()

	cfg := &config.Config{NoAuthMode: true}
	if store := trafficStoreForMode(cfg); store != nil {
		t.Fatal("expected nil traffic store in NO_AUTH_MODE")
	}
}

func TestTrafficStoreForMode_NoAuthDisabled(t *testing.T) {
	t.Parallel()

	cfg := &config.Config{NoAuthMode: false, UserStorePath: filepath.Join(t.TempDir(), "data.db")}
	if store := trafficStoreForMode(cfg); store == nil {
		t.Fatal("expected non-nil traffic store when NO_AUTH_MODE is disabled")
	}
}

type staticResolver struct{ ip net.IP }

func (r staticResolver) Resolve(string) (net.IP, error) { return r.ip, nil }

func TestApplyDestinationGuard_BlocksByDefault(t *testing.T) {
	t.Parallel()

	cfg := &config.Config{DestTimeout: time.Second}
	httpCfg := &httpproxy.Config{}
	socksCfg := &socks5.Config{}

	if !applyDestinationGuard(cfg, httpCfg, socksCfg, staticResolver{net.ParseIP("10.0.0.5")}) {
		t.Fatal("expected guard to be active by default")
	}

	for name, dial := range map[string]func(string, string) (net.Conn, error){
		"http":   httpCfg.Dial,
		"socks5": socksCfg.Dial,
	} {
		if _, err := dial("tcp", "127.0.0.1:9090"); !errors.Is(err, destguard.ErrBlockedDestination) {
			t.Fatalf("%s: expected blocked loopback, got %v", name, err)
		}
		if _, err := dial("tcp", "internal.example:80"); !errors.Is(err, destguard.ErrBlockedDestination) {
			t.Fatalf("%s: expected blocked private hostname, got %v", name, err)
		}
	}
}

func TestApplyDestinationGuard_TorModeSkipsLocalResolution(t *testing.T) {
	t.Parallel()

	var dialed string
	torDial := func(network, addr string) (net.Conn, error) {
		dialed = addr
		return nil, errors.New("tor not running")
	}
	cfg := &config.Config{TorEnabled: true}
	httpCfg := &httpproxy.Config{Dial: torDial}
	socksCfg := &socks5.Config{Dial: torDial}

	applyDestinationGuard(cfg, httpCfg, socksCfg, staticResolver{net.ParseIP("10.0.0.5")})

	_, _ = httpCfg.Dial("tcp", "example.onion:80")
	if dialed != "example.onion:80" {
		t.Fatalf("expected hostname passed to Tor unchanged, got %q", dialed)
	}
	if _, err := socksCfg.Dial("tcp", "127.0.0.1:80"); !errors.Is(err, destguard.ErrBlockedDestination) {
		t.Fatalf("expected literal loopback blocked in Tor mode, got %v", err)
	}
}

func TestApplyDestinationGuard_AllowPrivate(t *testing.T) {
	t.Parallel()

	cfg := &config.Config{AllowPrivateDestinations: true}
	httpCfg := &httpproxy.Config{}
	socksCfg := &socks5.Config{}

	if applyDestinationGuard(cfg, httpCfg, socksCfg, nil) {
		t.Fatal("expected guard to be disabled")
	}
	if httpCfg.Dial != nil || socksCfg.Dial != nil {
		t.Fatal("expected dialers to be left untouched")
	}
}
