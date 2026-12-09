package oidcstore_test

import (
	"context"
	"crypto/ed25519"
	"slices"
	"testing"

	"github.com/go-jose/go-jose/v4"
	"github.com/zitadel/oidc/v3/pkg/oidc"
)

func TestPrivateClaimsHaveEmail(t *testing.T) {
	f := newFixture(t)
	userID := f.insertUser(t, "a@example.com")

	for _, clientID := range []string{"money-tracker", "todo-grande", "my-player"} {
		claims, err := f.store.GetPrivateClaimsFromScopes(context.Background(), userID, clientID, []string{"openid"})
		if err != nil {
			t.Fatalf("%s: GetPrivateClaimsFromScopes: %v", clientID, err)
		}
		if claims["email"] != "a@example.com" {
			t.Errorf("%s: claims = %v, want the email", clientID, claims)
		}
	}
}

func TestUserinfoEmailScope(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	userID := f.insertUser(t, "a@example.com")

	var info oidc.UserInfo
	if err := f.store.SetUserinfoFromScopes(ctx, &info, userID, "my-player", []string{"openid"}); err != nil {
		t.Fatalf("SetUserinfoFromScopes: %v", err)
	}
	if info.Subject != userID || info.Email != "" {
		t.Errorf("without email scope: sub %q, email %q", info.Subject, info.Email)
	}

	info = oidc.UserInfo{}
	if err := f.store.SetUserinfoFromScopes(ctx, &info, userID, "my-player", []string{"openid", "email"}); err != nil {
		t.Fatalf("SetUserinfoFromScopes: %v", err)
	}
	if info.Subject != userID || info.Email != "a@example.com" || !bool(info.EmailVerified) {
		t.Errorf("with email scope: sub %q, email %q, verified %v", info.Subject, info.Email, info.EmailVerified)
	}
}

func TestKeySetHasAllKeys(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()

	set, err := f.store.KeySet(ctx)
	if err != nil {
		t.Fatalf("KeySet: %v", err)
	}
	var kids []string
	for _, k := range set {
		kids = append(kids, k.ID())
		if k.Algorithm() != jose.EdDSA || k.Use() != "sig" {
			t.Errorf("key %s: alg %q, use %q", k.ID(), k.Algorithm(), k.Use())
		}
		if _, ok := k.Key().(ed25519.PublicKey); !ok {
			t.Errorf("key %s: %T, want ed25519.PublicKey", k.ID(), k.Key())
		}
	}
	slices.Sort(kids)
	want := slices.Clone(f.kids)
	slices.Sort(want)
	if !slices.Equal(kids, want) {
		t.Errorf("kids = %v, want %v", kids, want)
	}

	signing, err := f.store.SigningKey(ctx)
	if err != nil {
		t.Fatalf("SigningKey: %v", err)
	}
	if signing.ID() != f.activeKID || signing.SignatureAlgorithm() != jose.EdDSA {
		t.Errorf("signing key = %s %s, want %s EdDSA", signing.ID(), signing.SignatureAlgorithm(), f.activeKID)
	}
}

func TestAuthorizeClientSecret(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()

	if err := f.store.AuthorizeClientIDSecret(ctx, "my-player", myPlayerSecret); err != nil {
		t.Errorf("right secret: %v", err)
	}
	if err := f.store.AuthorizeClientIDSecret(ctx, "my-player", "wrong"); err == nil {
		t.Error("wrong secret passed")
	}
	if err := f.store.AuthorizeClientIDSecret(ctx, "money-tracker", ""); err == nil {
		t.Error("public client passed")
	}
}
