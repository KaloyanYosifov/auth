package config

import (
	"encoding/base64"
	"net/netip"
	"strings"
	"testing"
)

func testKey(b byte) string {
	k := make([]byte, 32)
	for i := range k {
		k[i] = b
	}
	return base64.StdEncoding.EncodeToString(k)
}

func validEnv() map[string]string {
	return map[string]string{
		"AUTH_ISSUER":             "https://auth.kyosifov.com",
		"DATABASE_URL":            "postgres://auth@localhost/auth",
		"AUTH_SIGNING_KEYS":       "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n",
		"AUTH_SIGNING_KEY_ACTIVE": "abcdefghijklmnop",
		"AUTH_CLIENTS_FILE":       "/etc/auth/clients.yaml",
		"AUTH_CRYPTO_KEY":         testKey(1),
		"TOTP_ENC_KEY":            testKey(2),
		"TRUSTED_PROXY_CIDRS":     "10.0.0.0/8, 192.168.1.0/24",
	}
}

func load(env map[string]string) (*Config, error) {
	return Load(func(k string) string { return env[k] })
}

func TestLoadValid(t *testing.T) {
	env := validEnv()
	cfg, err := load(env)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Issuer != env["AUTH_ISSUER"] {
		t.Errorf("Issuer = %q", cfg.Issuer)
	}
	if cfg.DatabaseURL != env["DATABASE_URL"] {
		t.Errorf("DatabaseURL = %q", cfg.DatabaseURL)
	}
	if cfg.ListenAddr != ":8080" {
		t.Errorf("ListenAddr = %q, want :8080", cfg.ListenAddr)
	}
	if cfg.SigningKeysPEM != strings.TrimSpace(env["AUTH_SIGNING_KEYS"]) {
		t.Errorf("SigningKeysPEM = %q", cfg.SigningKeysPEM)
	}
	if cfg.ActiveKID != env["AUTH_SIGNING_KEY_ACTIVE"] {
		t.Errorf("ActiveKID = %q", cfg.ActiveKID)
	}
	if cfg.ClientsFile != env["AUTH_CLIENTS_FILE"] {
		t.Errorf("ClientsFile = %q", cfg.ClientsFile)
	}
	if cfg.CryptoKey[0] != 1 || cfg.CryptoKey[31] != 1 {
		t.Errorf("CryptoKey = %v", cfg.CryptoKey)
	}
	if len(cfg.TOTPEncKey) != 32 || cfg.TOTPEncKey[0] != 2 {
		t.Errorf("TOTPEncKey = %v", cfg.TOTPEncKey)
	}
	if cfg.TOTPDisabled {
		t.Error("TOTPDisabled = true, want false")
	}
	want := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("192.168.1.0/24")}
	if len(cfg.TrustedProxyCIDRs) != len(want) || cfg.TrustedProxyCIDRs[0] != want[0] || cfg.TrustedProxyCIDRs[1] != want[1] {
		t.Errorf("TrustedProxyCIDRs = %v, want %v", cfg.TrustedProxyCIDRs, want)
	}
	if !cfg.CookieSecure {
		t.Error("CookieSecure = false, want true by default")
	}

	env["LISTEN_ADDR"] = ":9000"
	env["COOKIE_SECURE"] = "false"
	cfg, err = load(env)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.ListenAddr != ":9000" {
		t.Errorf("ListenAddr = %q, want :9000", cfg.ListenAddr)
	}
	if cfg.CookieSecure {
		t.Error("CookieSecure = true, want false")
	}
}

func TestLoadMetricsAddr(t *testing.T) {
	env := validEnv()
	cfg, err := load(env)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.MetricsAddr != ":9090" {
		t.Errorf("MetricsAddr = %q, want :9090", cfg.MetricsAddr)
	}

	env["METRICS_ADDR"] = ":9999"
	if cfg, err = load(env); err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.MetricsAddr != ":9999" {
		t.Errorf("MetricsAddr = %q, want :9999", cfg.MetricsAddr)
	}
}

func TestLoadMissing(t *testing.T) {
	_, err := load(map[string]string{})
	if err == nil {
		t.Fatal("Load of an empty environment: want error")
	}
	for _, name := range []string{
		"AUTH_ISSUER", "DATABASE_URL", "AUTH_SIGNING_KEYS", "AUTH_SIGNING_KEY_ACTIVE",
		"AUTH_CLIENTS_FILE", "AUTH_CRYPTO_KEY", "TOTP_ENC_KEY",
	} {
		if !strings.Contains(err.Error(), name) {
			t.Errorf("error does not name %s: %v", name, err)
		}
	}
}

func TestTOTPDisabledOnlyOnLocalhost(t *testing.T) {
	env := validEnv()
	env["DISABLE_TOTP"] = "true"
	_, err := load(env)
	if err == nil || !strings.Contains(err.Error(), "DISABLE_TOTP") {
		t.Fatalf("DISABLE_TOTP on a public issuer: err = %v, want error that names DISABLE_TOTP", err)
	}

	env["AUTH_ISSUER"] = "http://localhost:8090"
	cfg, err := load(env)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !cfg.TOTPDisabled {
		t.Error("TOTPDisabled = false, want true")
	}
}

func TestIssuerMustBeHTTPS(t *testing.T) {
	env := validEnv()
	env["AUTH_ISSUER"] = "http://auth.kyosifov.com"
	_, err := load(env)
	if err == nil || !strings.Contains(err.Error(), "AUTH_ISSUER") {
		t.Fatalf("http issuer: err = %v, want error that names AUTH_ISSUER", err)
	}

	for _, issuer := range []string{"http://localhost:8090", "http://127.0.0.1:8090"} {
		env["AUTH_ISSUER"] = issuer
		if _, err := load(env); err != nil {
			t.Errorf("issuer %s: %v", issuer, err)
		}
	}
}

func TestKeyLengths(t *testing.T) {
	short := base64.StdEncoding.EncodeToString(make([]byte, 16))
	for _, name := range []string{"TOTP_ENC_KEY", "AUTH_CRYPTO_KEY"} {
		for _, value := range []string{short, "not base64!"} {
			env := validEnv()
			env[name] = value
			_, err := load(env)
			if err == nil || !strings.Contains(err.Error(), name) {
				t.Errorf("%s=%q: err = %v, want error that names %s", name, value, err, name)
			}
		}
	}
}
