package main

import (
	"context"
	"crypto/rsa"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	accessjwt "github.com/cohesian-projects/auth-service/internal/infra/jwt"
	"github.com/cohesian-projects/auth-service/internal/infra/mail"
	"github.com/cohesian-projects/auth-service/internal/logic/auth/iam"
	"github.com/golang-jwt/jwt/v5"
)

type config struct {
	mode            string
	profileDatabase string
	origin          url.URL
	address         string
	database        string
	privateKey      *rsa.PrivateKey
	keys            accessjwt.KeySet
	audience        string
	ttl             time.Duration
	sender          iam.ConfirmationSender
}

func loadConfig() (config, error) {
	var c config
	var err error
	dev := os.Getenv("AUTH_DEV_MODE") == "true"
	c.address = env("AUTH_ADDR", "127.0.0.1:8080")
	c.mode = env("AUTH_MODE", "primary")
	if c.mode != "primary" && c.mode != "reader" {
		return c, errors.New("AUTH_MODE must be primary or reader")
	}
	c.database = env("AUTH_DB_PATH", "auth.db")
	c.profileDatabase = env("AUTH_PROFILE_DB_PATH", "auth-profiles.db")
	origin := os.Getenv("AUTH_PUBLIC_URL")
	if dev && origin == "" {
		origin = "http://127.0.0.1:8080"
	}
	c.origin, err = parseOrigin(origin, dev, c.address)
	if err != nil {
		return c, err
	}
	c.audience = strings.TrimSpace(os.Getenv("AUTH_TOKEN_AUDIENCE"))
	if dev && c.audience == "" {
		c.audience = "auth-local"
	}
	if c.audience == "" {
		return c, errors.New("AUTH_TOKEN_AUDIENCE is required")
	}
	if c.mode == "reader" {
		return c, nil
	}
	c.ttl, err = time.ParseDuration(env("AUTH_TOKEN_TTL", "15m"))
	if err != nil || c.ttl < time.Second || c.ttl > time.Hour {
		return c, errors.New("AUTH_TOKEN_TTL must be between 1s and 1h")
	}
	c.privateKey, c.keys, err = loadKeys(os.Getenv("AUTH_SIGNING_KEY_FILE"), os.Getenv("AUTH_VERIFY_KEYS_DIR"))
	if err != nil {
		return c, err
	}
	if os.Getenv("SMTP_ADDR") == "" && dev {
		c.sender = developmentMail{}
	} else {
		c.sender, err = mail.NewSMTP(os.Getenv("SMTP_ADDR"), os.Getenv("SMTP_FROM"), os.Getenv("SMTP_USER"), os.Getenv("SMTP_PASSWORD"))
	}
	return c, err
}

func parseOrigin(value string, dev bool, address string) (url.URL, error) {
	origin, err := url.Parse(value)
	if err != nil || origin.Hostname() == "" || origin.User != nil || origin.RawQuery != "" ||
		origin.ForceQuery || origin.Fragment != "" || (origin.EscapedPath() != "" && origin.EscapedPath() != "/") {
		return url.URL{}, errors.New("AUTH_PUBLIC_URL must be an origin without a path, user information, query, or fragment")
	}
	if dev {
		host, _, err := net.SplitHostPort(address)
		if err != nil || !isLoopback(host) || !isLoopback(origin.Hostname()) {
			return url.URL{}, errors.New("AUTH_DEV_MODE requires loopback addresses for AUTH_ADDR and AUTH_PUBLIC_URL")
		}
	}
	if origin.Scheme != "https" && !(dev && origin.Scheme == "http") {
		return url.URL{}, errors.New("AUTH_PUBLIC_URL must use HTTPS")
	}
	origin.Path = ""
	origin.RawPath = ""
	return *origin, nil
}

func isLoopback(host string) bool {
	return host == "localhost" || net.ParseIP(host).IsLoopback()
}

func loadKeys(signingFile, verifyDir string) (*rsa.PrivateKey, accessjwt.KeySet, error) {
	var set accessjwt.KeySet
	if signingFile == "" {
		return nil, set, errors.New("AUTH_SIGNING_KEY_FILE is required")
	}
	pem, err := os.ReadFile(signingFile)
	if err != nil {
		return nil, set, fmt.Errorf("read signing key: %w", err)
	}
	key, err := jwt.ParseRSAPrivateKeyFromPEM(pem)
	if err != nil {
		return nil, set, fmt.Errorf("parse signing key: %w", err)
	}
	if err := key.Validate(); err != nil {
		return nil, set, fmt.Errorf("validate signing key: %w", err)
	}
	public := []*rsa.PublicKey{&key.PublicKey}
	if verifyDir != "" {
		paths, err := filepath.Glob(filepath.Join(verifyDir, "*.pem"))
		if err != nil {
			return nil, set, err
		}
		if _, err := os.ReadDir(verifyDir); err != nil {
			return nil, set, fmt.Errorf("read verification key directory: %w", err)
		}
		for _, path := range paths {
			pem, err := os.ReadFile(path)
			if err != nil {
				return nil, set, err
			}
			key, err := jwt.ParseRSAPublicKeyFromPEM(pem)
			if err != nil {
				return nil, set, fmt.Errorf("parse verification key %s: %w", path, err)
			}
			public = append(public, key)
		}
	}
	set, err = accessjwt.NewKeySet(public...)
	return key, set, err
}

func env(key, fallback string) string {
	if value := os.Getenv(key); value != "" {
		return value
	}
	return fallback
}

type developmentMail struct{}

func (developmentMail) SendConfirmation(_ context.Context, _, link string) error {
	slog.Info("development confirmation email", "link", link)
	return nil
}
