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

	accessjwt "github.com/cohesian-projects/auth-service/internal/infra/jwt"
	"github.com/cohesian-projects/auth-service/internal/infra/sqlite"
	"github.com/cohesian-projects/auth-service/internal/logic/auth/iam"
	"github.com/cohesian-projects/auth-service/internal/logic/auth/users"
	"github.com/cohesian-projects/auth-service/internal/transport/httpapi"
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
	if config.mode == "reader" {
		return runReader(ctx, config)
	}
	return runPrimary(ctx, config)
}

func runPrimary(ctx context.Context, config config) error {
	db, err := sqlite.Open(ctx, config.database)
	if err != nil {
		return err
	}
	defer db.Close()

	projector, err := db.OpenProfileProjector(ctx, config.profileDatabase)
	if err != nil {
		return err
	}
	defer projector.Close()
	if err := projector.Sync(ctx); err != nil {
		return err
	}
	profiles, err := sqlite.OpenProfileReader(ctx, config.profileDatabase)
	if err != nil {
		return err
	}
	defer profiles.Close()
	projectionContext, stopProjection := context.WithCancel(ctx)
	projectionDone := make(chan struct{})
	go func() {
		defer close(projectionDone)
		projector.Run(projectionContext)
	}()
	defer func() {
		stopProjection()
		<-projectionDone
	}()

	providers, err := configureProviders(config.origin, db)
	if err != nil {
		return err
	}
	confirmURL := config.origin
	confirmURL.Path = "/v1/iam/email/confirm"
	api := httpapi.API{
		ProfileQuery:        users.ProfileQuery{Reader: profiles},
		UpdateProfile:       users.ChangeDisplayName{Writer: db},
		LocalRegistry:       iam.Registry[iam.LocalInput]{Strategy: iam.LocalRegistry{Store: db}},
		LocalAuthentication: iam.Authentication[iam.LocalInput]{Strategy: iam.LocalAuthentication{Store: db}},
		Confirmation:        iam.EmailConfirmation{Store: db, Sender: config.sender, Link: confirmURL},
		Flows:               iam.Flows{Store: db},
		Providers:           providers,
		Issuer:              accessjwt.Issuer{PrivateKey: config.privateKey, Issuer: config.origin.String(), Audience: config.audience, TTL: config.ttl},
		Verifier:            accessjwt.Verifier{KeySet: config.keys, Issuer: config.origin.String(), Audience: config.audience},
		JWKS:                config.keys.JWKS,
		SecureCookies:       config.origin.Scheme == "https",
	}
	return serve(ctx, config.address, api.Handler())
}

func runReader(ctx context.Context, config config) error {
	profiles, err := sqlite.OpenProfileReader(ctx, config.profileDatabase)
	if err != nil {
		return err
	}
	defer profiles.Close()
	verifier, err := accessjwt.NewRemoteVerifier(config.origin.String(), config.audience)
	if err != nil {
		return err
	}
	api := httpapi.API{ProfileQuery: users.ProfileQuery{Reader: profiles}, Verifier: verifier}
	return serve(ctx, config.address, api.ReadHandler())
}

func serve(ctx context.Context, address string, handler http.Handler) error {
	server := &http.Server{
		Addr: address, Handler: handler, ReadHeaderTimeout: 5 * time.Second,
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
