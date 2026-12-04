package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/cohesian-projects/auth-service/infra/httpapi"
	accessjwt "github.com/cohesian-projects/auth-service/infra/jwt"
	"github.com/cohesian-projects/auth-service/infra/oauth"
	"github.com/cohesian-projects/auth-service/infra/sqlite"
	"github.com/cohesian-projects/auth-service/module/iam"
)

func main() {
	if err := run(); err != nil {
		slog.Error("auth service stopped", "error", err)
		os.Exit(1)
	}
}

func run() error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	config, err := loadConfig()
	if err != nil {
		return err
	}
	db, err := sqlite.Open(ctx, config.database)
	if err != nil {
		return err
	}
	defer db.Close()

	providers, err := configureProviders(config.origin, db)
	if err != nil {
		return err
	}
	confirmURL := config.origin
	confirmURL.Path = "/v1/iam/email/confirm"
	api := httpapi.API{
		LocalRegistry:       iam.Registry[iam.LocalInput]{Strategy: iam.LocalRegistry{Store: db}},
		LocalAuthentication: iam.Authentication[iam.LocalInput]{Strategy: iam.LocalAuthentication{Store: db}},
		Confirmation:        iam.EmailConfirmation{Store: db, Sender: config.sender, Link: confirmURL},
		Flows:               oauth.Flows{Store: db},
		Providers:           providers,
		Issuer:              accessjwt.Issuer{PrivateKey: config.privateKey, Issuer: config.origin.String(), Audience: config.audience, TTL: config.ttl},
		Verifier:            accessjwt.Verifier{KeySet: config.keys, Issuer: config.origin.String(), Audience: config.audience},
		JWKS:                config.keys.JWKS,
		SecureCookies:       config.origin.Scheme == "https",
	}
	server := &http.Server{
		Addr: config.address, Handler: api.Handler(), ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout: 10 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: 60 * time.Second,
		MaxHeaderBytes: 16 << 10,
	}

	done := make(chan error, 1)
	go func() {
		slog.Info("auth service listening", "address", server.Addr)
		done <- server.ListenAndServe()
	}()
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		shutdown, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		if err := server.Shutdown(shutdown); err != nil {
			return fmt.Errorf("shut down server: %w", err)
		}
		if err := <-done; !errors.Is(err, http.ErrServerClosed) {
			return err
		}
		return nil
	}
}
