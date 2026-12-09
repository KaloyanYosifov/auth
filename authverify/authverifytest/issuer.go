// Package authverifytest gives app tests a JWKS server and signed access tokens.
package authverifytest

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/KaloyanYosifov/auth/authverify"
)

const keysPath = "/keys"

// Issuer signs access tokens and serves its public key as a JWKS.
type Issuer struct {
	server *httptest.Server
	key    ed25519.PrivateKey
	kid    string
}

// NewIssuer starts a JWKS server that t.Cleanup closes.
func NewIssuer(t testing.TB) *Issuer {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(pub)
	i := &Issuer{key: priv, kid: base64.RawURLEncoding.EncodeToString(sum[:])[:16]}

	mux := http.NewServeMux()
	mux.HandleFunc("GET "+keysPath, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"keys": []map[string]string{{
				"kty": "OKP",
				"crv": "Ed25519",
				"x":   base64.RawURLEncoding.EncodeToString(pub),
				"kid": i.kid,
				"use": "sig",
				"alg": "EdDSA",
			}},
		})
	})
	i.server = httptest.NewServer(mux)
	t.Cleanup(i.server.Close)
	return i
}

// Config returns a verifier config for this issuer and the audience.
func (i *Issuer) Config(audience string) authverify.Config {
	return authverify.Config{
		Issuer:   i.server.URL,
		JWKSURL:  i.server.URL + keysPath,
		Audience: audience,
	}
}

// Token returns an access token that is valid for 10 minutes.
func (i *Issuer) Token(t testing.TB, userID, email string, audience ...string) string {
	t.Helper()
	now := time.Now()
	claims := struct {
		jwt.RegisteredClaims
		Email string `json:"email,omitempty"`
	}{
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    i.server.URL,
			Subject:   userID,
			Audience:  audience,
			IssuedAt:  jwt.NewNumericDate(now),
			ExpiresAt: jwt.NewNumericDate(now.Add(10 * time.Minute)),
		},
		Email: email,
	}
	tok := jwt.NewWithClaims(jwt.SigningMethodEdDSA, claims)
	tok.Header["kid"] = i.kid
	s, err := tok.SignedString(i.key)
	if err != nil {
		t.Fatal(err)
	}
	return s
}
