package main

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/caarlos0/env/v10"
	"github.com/rs/zerolog"
	"github.com/ryanbekhen/nanoproxy/pkg/admin"
	"github.com/ryanbekhen/nanoproxy/pkg/config"
	"github.com/ryanbekhen/nanoproxy/pkg/credential"
	"github.com/ryanbekhen/nanoproxy/pkg/destguard"
	"github.com/ryanbekhen/nanoproxy/pkg/httpproxy"
	"github.com/ryanbekhen/nanoproxy/pkg/resolver"
	"github.com/ryanbekhen/nanoproxy/pkg/socks5"
	"github.com/ryanbekhen/nanoproxy/pkg/tor"
	"github.com/ryanbekhen/nanoproxy/pkg/traffic"

	_ "time/tzdata"
)

func main() {
	cfg := &config.Config{}
	logger := zerolog.New(zerolog.ConsoleWriter{Out: os.Stdout, TimeFormat: time.RFC3339}).With().Timestamp().Logger()

	if err := env.Parse(cfg); err != nil {
		logger.Fatal().Msg(err.Error())
	}

	level, err := zerolog.ParseLevel(strings.ToLower(strings.TrimSpace(cfg.LogLevel)))
	if err != nil {
		logger.Warn().Str("log_level", cfg.LogLevel).Msg("Invalid LOG_LEVEL, falling back to info")
		level = zerolog.InfoLevel
	}
	zerolog.SetGlobalLevel(level)
	logger = logger.Level(level)

	loc, _ := time.LoadLocation(cfg.Timezone)
	if loc != nil {
		time.Local = loc
	}

	credentials, userFileStore, err := buildCredentialStore(cfg)
	if err != nil {
		logger.Fatal().Err(err).Msg("Failed to initialize credentials")
	}
	proxyCredentials := proxyCredentialsForMode(cfg, credentials)
	if cfg.NoAuthMode {
		logger.Warn().Msg("NO_AUTH_MODE is enabled; proxy authentication, admin server, and database-backed state loading are skipped")
	}

	dnsResolver := &resolver.DNSResolver{}
	trafficTracker := traffic.NewTracker()

	trafficStore := trafficStoreForMode(cfg)
	if trafficStore != nil {
		if err := trafficTracker.LoadPersistedTotals(trafficStore); err != nil {
			logger.Warn().Err(err).Msg("Failed to load persisted traffic totals")
		}
	} else if cfg.NoAuthMode {
		logger.Info().Msg("Traffic persistence is disabled in NO_AUTH_MODE")
	}

	httpConfig := httpproxy.Config{
		Credentials:       proxyCredentials,
		Logger:            &logger,
		DestConnTimeout:   cfg.DestTimeout,
		ClientConnTimeout: cfg.ClientTimeout,
		Dial:              net.Dial,
		Resolver:          dnsResolver,
		Tracker:           trafficTracker,
	}

	httpServer := httpproxy.New(&httpConfig)

	socks5Config := socks5.Config{
		Logger:            &logger,
		DestConnTimeout:   cfg.DestTimeout,
		ClientConnTimeout: cfg.ClientTimeout,
		Resolver:          dnsResolver,
		Tracker:           trafficTracker,
	}

	if cfg.TorEnabled {
		torDialer := &tor.DefaultDialer{}
		socks5Config.Dial = torDialer.Dial
		httpConfig.Dial = torDialer.Dial
		logger.Info().Msg("Tor mode enabled")

		torController := tor.NewTorController(torDialer)
		ch := make(chan bool)
		go tor.SwitcherIdentity(&logger, torController, cfg.TorIdentityInterval, ch)

		go func() {
			<-ch
			logger.Fatal().Msg("Tor identity switcher stopped")
		}()
	}

	if applyDestinationGuard(cfg, &httpConfig, &socks5Config, dnsResolver) {
		logger.Info().Msg("Blocking proxy connections to loopback, private, and link-local destinations")
	} else {
		logger.Warn().Msg("ALLOW_PRIVATE_DESTINATIONS is enabled; proxy users can reach loopback, private, and link-local addresses")
	}

	if proxyCredentials != nil {
		authenticator := &socks5.UserPassAuthenticator{
			Credentials: proxyCredentials,
		}
		socks5Config.Authentication = append(socks5Config.Authentication, authenticator)
	}

	socks5Server := socks5.New(&socks5Config)

	go func() {
		logger.Info().Msgf("Starting HTTP proxy server on %s://%s", cfg.Network, cfg.ADDRHttp)

		server := &http.Server{
			Addr:         cfg.ADDRHttp,
			Handler:      httpServer,
			ReadTimeout:  15 * time.Second,
			WriteTimeout: 15 * time.Second,
			IdleTimeout:  60 * time.Second,
		}

		if err := server.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			logger.Fatal().Msg(err.Error())
		}
	}()

	go func() {
		logger.Info().Msgf("Starting SOCKS5 server on %s://%s", cfg.Network, cfg.ADDR)
		if err := socks5Server.ListenAndServe(cfg.Network, cfg.ADDR); err != nil {
			logger.Fatal().Msg(err.Error())
		}
	}()

	if adminEnabledForMode(cfg) {
		adminStore := admin.NewBoltAdminStore(cfg.UserStorePath)
		adminServer := admin.New(&admin.Config{
			Credentials:      credentials,
			UserStore:        userFileStore,
			AdminStore:       adminStore,
			TrafficStore:     trafficStore,
			Tracker:          trafficTracker,
			CookieSecure:     cfg.AdminCookieSecure,
			MaxLoginAttempts: cfg.AdminMaxLoginAttempts,
			LoginWindow:      cfg.AdminLoginWindow,
			LockoutDuration:  cfg.AdminLockoutDuration,
			AllowedOrigins:   cfg.AdminAllowedOrigins,
			Logger:           &logger,
		})

		go func() {
			logger.Info().Msgf("Starting admin server on %s", cfg.ADDRAdmin)

			server := &http.Server{
				Addr:         cfg.ADDRAdmin,
				Handler:      adminServer.Handler(),
				ReadTimeout:  15 * time.Second,
				WriteTimeout: 15 * time.Second,
				IdleTimeout:  60 * time.Second,
			}

			if err := server.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
				logger.Fatal().Msg(err.Error())
			}
		}()
	} else {
		logger.Info().Msg("Admin server startup is skipped in NO_AUTH_MODE")
	}

	select {}
}

func buildCredentialStore(cfg *config.Config) (*credential.StaticCredentialStore, credential.PersistentStore, error) {
	if cfg == nil {
		return nil, nil, fmt.Errorf("config is nil")
	}

	noAuthMode := cfg.NoAuthMode
	userStorePath := cfg.UserStorePath

	if noAuthMode {
		return credential.NewStaticCredentialStore(), nil, nil
	}

	userStore := credential.NewBoltStore(userStorePath)

	credentials := credential.NewStaticCredentialStore()
	if err := credential.LoadInto(userStore, credentials); err != nil {
		return nil, userStore, fmt.Errorf("load persisted proxy users: %w", err)
	}

	return credentials, userStore, nil
}

// applyDestinationGuard wraps both frontends' dialers so they refuse
// loopback, private, link-local, and other internal destinations, unless
// ALLOW_PRIVATE_DESTINATIONS is set. It reports whether the guard is active.
func applyDestinationGuard(cfg *config.Config, httpConfig *httpproxy.Config, socks5Config *socks5.Config, res resolver.Resolver) bool {
	if cfg.AllowPrivateDestinations {
		return false
	}

	// In Tor mode hostnames are left for Tor to resolve, so no DNS leaks.
	guard := &destguard.Guard{Resolver: res, ResolveHostnames: !cfg.TorEnabled}

	if httpConfig.Dial == nil {
		httpConfig.Dial = net.Dial
	}
	httpConfig.Dial = guard.Wrap(httpConfig.Dial)

	socksDial := socks5Config.Dial
	if socksDial == nil {
		destTimeout := cfg.DestTimeout
		if destTimeout == 0 {
			destTimeout = 5 * time.Second
		}
		socksDial = func(network, addr string) (net.Conn, error) {
			return net.DialTimeout(network, addr, destTimeout)
		}
	}
	socks5Config.Dial = guard.Wrap(socksDial)

	return true
}

func proxyCredentialsForMode(cfg *config.Config, credentials *credential.StaticCredentialStore) credential.Store {
	if cfg != nil && cfg.NoAuthMode {
		return nil
	}
	return credentials
}

func adminEnabledForMode(cfg *config.Config) bool {
	if cfg == nil {
		return true
	}
	return !cfg.NoAuthMode
}

func trafficStoreForMode(cfg *config.Config) traffic.Store {
	if cfg == nil || cfg.NoAuthMode {
		return nil
	}
	return traffic.NewBoltStore(cfg.UserStorePath)
}
