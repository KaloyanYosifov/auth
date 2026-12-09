package oidcstore

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"slices"

	"github.com/go-jose/go-jose/v4"
	"github.com/jackc/pgx/v5"
	"github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"
)

var errJWTProfile = errors.New("JWT profile is not supported")

// GetClientByClientID returns the client of the client file.
func (s *Store) GetClientByClientID(_ context.Context, clientID string) (op.Client, error) {
	c, ok := s.clients.Get(clientID)
	if !ok {
		return nil, fmt.Errorf("unknown client %q", clientID)
	}
	return c, nil
}

// AuthorizeClientIDSecret checks the secret of a confidential client.
func (s *Store) AuthorizeClientIDSecret(_ context.Context, clientID, clientSecret string) error {
	c, ok := s.clients.Get(clientID)
	if !ok {
		return fmt.Errorf("unknown client %q", clientID)
	}
	if !c.CheckSecret(clientSecret) {
		return errors.New("invalid client secret")
	}
	return nil
}

// SetUserinfoFromScopes sets sub and, with the email scope, the email.
func (s *Store) SetUserinfoFromScopes(ctx context.Context, info *oidc.UserInfo, userID, _ string, scopes []string) error {
	info.Subject = userID
	if !slices.Contains(scopes, oidc.ScopeEmail) {
		return nil
	}
	email, err := s.email(ctx, userID)
	if err != nil {
		return err
	}
	info.Email = email
	info.EmailVerified = true
	return nil
}

// SetUserinfoFromToken sets sub and the email. Access tokens are not stored,
// so their scopes are not known here. Every access token has the email claim,
// so the email is always set.
func (s *Store) SetUserinfoFromToken(ctx context.Context, info *oidc.UserInfo, _, subject, _ string) error {
	return s.SetUserinfoFromScopes(ctx, info, subject, "", []string{oidc.ScopeEmail})
}

// SetIntrospectionFromToken sets sub and the email, as SetUserinfoFromToken.
func (s *Store) SetIntrospectionFromToken(ctx context.Context, resp *oidc.IntrospectionResponse, _, subject, _ string) error {
	email, err := s.email(ctx, subject)
	if err != nil {
		return err
	}
	resp.Subject = subject
	resp.Email = email
	resp.EmailVerified = true
	return nil
}

// GetPrivateClaimsFromScopes adds the email claim to the access tokens of all clients.
func (s *Store) GetPrivateClaimsFromScopes(ctx context.Context, userID, _ string, _ []string) (map[string]any, error) {
	email, err := s.email(ctx, userID)
	if err != nil {
		return nil, err
	}
	return map[string]any{"email": email}, nil
}

func (s *Store) GetKeyByIDAndClientID(context.Context, string, string) (*jose.JSONWebKey, error) {
	return nil, errJWTProfile
}

func (s *Store) ValidateJWTProfileScopes(context.Context, string, []string) ([]string, error) {
	return nil, errJWTProfile
}

func (s *Store) email(ctx context.Context, userID string) (string, error) {
	var email string
	err := s.pool.QueryRow(ctx, `SELECT email::text FROM users WHERE id::text = $1`, userID).Scan(&email)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", fmt.Errorf("unknown user %q", userID)
	}
	if err != nil {
		return "", fmt.Errorf("select user email: %w", err)
	}
	return email, nil
}

type signingKey struct {
	kid string
	key ed25519.PrivateKey
}

func (k signingKey) SignatureAlgorithm() jose.SignatureAlgorithm { return jose.EdDSA }
func (k signingKey) Key() any                                    { return k.key }
func (k signingKey) ID() string                                  { return k.kid }

type publicKey struct {
	kid string
	key ed25519.PublicKey
}

func (k publicKey) ID() string                         { return k.kid }
func (k publicKey) Algorithm() jose.SignatureAlgorithm { return jose.EdDSA }
func (k publicKey) Use() string                        { return "sig" }
func (k publicKey) Key() any                           { return k.key }

// SigningKey returns the active key.
func (s *Store) SigningKey(context.Context) (op.SigningKey, error) {
	kid, key := s.keys.Active()
	return signingKey{kid: kid, key: key}, nil
}

func (s *Store) SignatureAlgorithms(context.Context) ([]jose.SignatureAlgorithm, error) {
	return []jose.SignatureAlgorithm{jose.EdDSA}, nil
}

// KeySet returns all public keys, sorted by kid.
func (s *Store) KeySet(context.Context) ([]op.Key, error) {
	public := s.keys.Public()
	kids := make([]string, 0, len(public))
	for kid := range public {
		kids = append(kids, kid)
	}
	slices.Sort(kids)
	set := make([]op.Key, 0, len(kids))
	for _, kid := range kids {
		set = append(set, publicKey{kid: kid, key: public[kid]})
	}
	return set, nil
}
