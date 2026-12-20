// Package config reads the auth-server settings from the environment.
package config

import (
	"encoding/base64"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
)

type Config struct {
	Issuer      string
	DatabaseURL string
	ListenAddr  string
	// MetricsAddr is the listener of /metrics. It must not be the public port.
	MetricsAddr string
	// SigningKeysPEM holds one or more PKCS#8 Ed25519 PEM blocks. The keys
	// package parses them.
	SigningKeysPEM string
	ActiveKID      string
	ClientsFile    string
	// CryptoKey is op.Config.CryptoKey.
	CryptoKey  [32]byte
	TOTPEncKey []byte
	// TOTPDisabled skips the TOTP step. Load allows it only when Issuer is a
	// localhost URL.
	TOTPDisabled      bool
	TrustedProxyCIDRs []netip.Prefix
	CookieSecure      bool
}

// Load reads the configuration through getenv (os.Getenv in production).
// The returned error names every missing or invalid variable.
func Load(getenv func(string) string) (*Config, error) {
	var errs []error
	required := func(name string) string {
		v := strings.TrimSpace(getenv(name))
		if v == "" {
			errs = append(errs, fmt.Errorf("%s is required", name))
		}
		return v
	}

	cfg := &Config{
		Issuer:         required("AUTH_ISSUER"),
		DatabaseURL:    required("DATABASE_URL"),
		ListenAddr:     strings.TrimSpace(getenv("LISTEN_ADDR")),
		SigningKeysPEM: required("AUTH_SIGNING_KEYS"),
		ActiveKID:      required("AUTH_SIGNING_KEY_ACTIVE"),
		ClientsFile:    required("AUTH_CLIENTS_FILE"),
		CookieSecure:   true,
	}
	if cfg.ListenAddr == "" {
		cfg.ListenAddr = ":8080"
	}
	if cfg.MetricsAddr = strings.TrimSpace(getenv("METRICS_ADDR")); cfg.MetricsAddr == "" {
		cfg.MetricsAddr = ":9090"
	}

	if cfg.Issuer != "" {
		u, err := url.Parse(cfg.Issuer)
		switch {
		case err != nil || u.Host == "":
			errs = append(errs, errors.New("AUTH_ISSUER: must be an absolute URL with a scheme and a host"))
		case u.Scheme != "https" && !(u.Scheme == "http" && isLocalhost(u)):
			errs = append(errs, errors.New("AUTH_ISSUER: must be https, except for a localhost URL"))
		}
	}

	if key, ok := key32(required, "AUTH_CRYPTO_KEY", &errs); ok {
		cfg.CryptoKey = [32]byte(key)
	}
	if key, ok := key32(required, "TOTP_ENC_KEY", &errs); ok {
		cfg.TOTPEncKey = key
	}

	if v := strings.TrimSpace(getenv("COOKIE_SECURE")); v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			errs = append(errs, fmt.Errorf("COOKIE_SECURE: %w", err))
		}
		cfg.CookieSecure = b
	}

	if v := strings.TrimSpace(getenv("DISABLE_TOTP")); v != "" {
		b, err := strconv.ParseBool(v)
		switch {
		case err != nil:
			errs = append(errs, fmt.Errorf("DISABLE_TOTP: %w", err))
		case b && !isLocalhostURL(cfg.Issuer):
			errs = append(errs, errors.New("DISABLE_TOTP: allowed only when AUTH_ISSUER is a localhost URL"))
		default:
			cfg.TOTPDisabled = b
		}
	}

	for _, s := range splitList(getenv("TRUSTED_PROXY_CIDRS")) {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			errs = append(errs, fmt.Errorf("TRUSTED_PROXY_CIDRS: %w", err))
			continue
		}
		cfg.TrustedProxyCIDRs = append(cfg.TrustedProxyCIDRs, p.Masked())
	}

	if len(errs) > 0 {
		return nil, errors.Join(errs...)
	}
	return cfg, nil
}

// key32 reads a required base64 variable that must decode to 32 bytes.
func key32(required func(string) string, name string, errs *[]error) ([]byte, bool) {
	v := required(name)
	if v == "" {
		return nil, false
	}
	key, err := base64.StdEncoding.DecodeString(v)
	switch {
	case err != nil:
		*errs = append(*errs, fmt.Errorf("%s: not valid base64: %w", name, err))
		return nil, false
	case len(key) != 32:
		*errs = append(*errs, fmt.Errorf("%s: must decode to 32 bytes, got %d", name, len(key)))
		return nil, false
	}
	return key, true
}

func isLocalhostURL(s string) bool {
	u, err := url.Parse(s)
	return err == nil && isLocalhost(u)
}

func isLocalhost(u *url.URL) bool {
	switch u.Hostname() {
	case "localhost", "127.0.0.1", "::1":
		return true
	}
	return false
}

func splitList(s string) []string {
	var out []string
	for _, part := range strings.Split(s, ",") {
		if part = strings.TrimSpace(part); part != "" {
			out = append(out, part)
		}
	}
	return out
}
