// Package authverify checks the access tokens of auth-server in the apps. It
// fetches the public keys from the JWKS and holds no private key.
package authverify

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

const defaultTimeout = 10 * time.Second

// Config tells a Verifier which tokens to accept. A nil HTTPClient means a
// client with a 10 second timeout.
type Config struct {
	Issuer     string
	JWKSURL    string
	Audience   string
	HTTPClient *http.Client
}

// Verifier checks EdDSA access tokens against the keys of the JWKS.
type Verifier struct {
	issuer   string
	audience string
	keys     *keySet
}

// New makes a Verifier. It does not fetch the JWKS, so an app can start
// while auth-server is down.
func New(cfg Config) (*Verifier, error) {
	switch {
	case cfg.Issuer == "":
		return nil, errors.New("authverify: empty issuer")
	case cfg.JWKSURL == "":
		return nil, errors.New("authverify: empty JWKS URL")
	case cfg.Audience == "":
		return nil, errors.New("authverify: empty audience")
	}
	client := cfg.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: defaultTimeout}
	}
	return &Verifier{
		issuer:   cfg.Issuer,
		audience: cfg.Audience,
		keys:     newKeySet(cfg.JWKSURL, client),
	}, nil
}

type claims struct {
	jwt.RegisteredClaims
	Email string `json:"email"`
	// Only ID tokens have these claims.
	Azp    string `json:"azp"`
	Nonce  string `json:"nonce"`
	AtHash string `json:"at_hash"`
}

// RequireUser lets a request through only with a valid access token in the
// Authorization header. It puts the user ID and the email in the request
// context, so that next can read them with UserID and Email. Else it writes
// 401 unauthorized.
func (v *Verifier) RequireUser(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		scheme, token, _ := strings.Cut(r.Header.Get("Authorization"), " ")
		if strings.EqualFold(scheme, "Bearer") && token != "" {
			if c, err := v.parse(r, token); err == nil {
				next.ServeHTTP(w, r.WithContext(withUser(r.Context(), c.Subject, c.Email)))
				return
			}
		}
		w.Header().Set("WWW-Authenticate", "Bearer")
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "unauthorized"})
	})
}

func (v *Verifier) parse(r *http.Request, token string) (*claims, error) {
	var c claims
	_, err := jwt.ParseWithClaims(token, &c,
		func(t *jwt.Token) (any, error) {
			kid, _ := t.Header["kid"].(string)
			if kid == "" {
				return nil, errors.New("token has no kid")
			}
			return v.keys.key(r.Context(), kid)
		},
		jwt.WithValidMethods([]string{jwt.SigningMethodEdDSA.Alg()}),
		jwt.WithIssuer(v.issuer),
		jwt.WithAudience(v.audience),
		jwt.WithExpirationRequired(),
	)
	if err != nil {
		return nil, err
	}
	if c.Subject == "" {
		return nil, errors.New("token has no subject")
	}
	if c.Azp != "" || c.Nonce != "" || c.AtHash != "" {
		return nil, errors.New("token is an ID token")
	}
	return &c, nil
}
