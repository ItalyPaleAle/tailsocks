package main

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"log/slog"
	"net"

	"github.com/armon/go-socks5"
	tssocks "tailscale.com/net/socks5"
)

// singleCredentialStore is a socks5.CredentialStore that accepts exactly one username/password pair
type singleCredentialStore struct {
	username string
	password string
}

func (c singleCredentialStore) Valid(user, password string) bool {
	userMatch := subtle.ConstantTimeCompare([]byte(user), []byte(c.username)) == 1
	passMatch := subtle.ConstantTimeCompare([]byte(password), []byte(c.password)) == 1
	return userMatch && passMatch
}

// startSocksProxy begins listening for SOCKS5 connections on addr, routing all traffic through the dialer
// When username is non-empty, clients must authenticate with matching SOCKS5 username/password credentials
// The returned listener should be closed to stop the server, and the returned channel is closed once the server stops serving
func startSocksProxy(ctx context.Context, d dialer, resolver socks5.NameResolver, addr string, username string, password string) (net.Listener, <-chan struct{}, error) {
	nlc := net.ListenConfig{}
	l, err := nlc.Listen(ctx, "tcp", addr)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to listen on '%s': %w", addr, err)
	}

	// Tailscale's UDP relay does not restrict datagrams to the TCP peer
	// Keep externally reachable listeners TCP-only, including wildcard binds
	var serve func(net.Listener) error
	tcpAddr, ok := l.Addr().(*net.TCPAddr)
	if ok && tcpAddr.IP.IsLoopback() {
		server := &tssocks.Server{
			Dialer:   d.Dial,
			Username: username,
			Password: password,
			Logf: func(format string, args ...any) {
				slog.Debug(fmt.Sprintf(format, args...), "scope", "socks")
			},
		}
		serve = server.Serve
	} else {
		cfg := &socks5.Config{
			Dial:     d.Dial,
			Resolver: resolver,
			Logger:   slog.NewLogLogger(slog.Default().With("scope", "socks").Handler(), slog.LevelInfo),
		}
		if username != "" {
			cfg.Credentials = singleCredentialStore{username: username, password: password}
		}
		server, createErr := socks5.New(cfg)
		if createErr != nil {
			_ = l.Close()
			return nil, nil, fmt.Errorf("error creating socks5 server: %w", createErr)
		}
		serve = server.Serve
	}

	doneCh := make(chan struct{})
	go func() {
		defer close(doneCh)

		serveErr := serve(l)
		if !errors.Is(serveErr, net.ErrClosed) {
			slog.Warn("SOCKS server stopped", "error", serveErr)
		} else {
			slog.Info("SOCKS server stopped")
		}
	}()

	return l, doneCh, nil
}
