package auth_test

import (
	"context"
	"encoding/base64"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/KaloyanYosifov/auth/internal/auth"
	"github.com/KaloyanYosifov/auth/internal/authdb"
	"github.com/KaloyanYosifov/auth/pgtest"
)

var (
	testScopes   = []string{"openid", "email", "offline_access"}
	testAudience = []string{"mt-api", "mt-powersync"}
	testAuthTime = time.Date(2026, 10, 19, 11, 0, 0, 0, time.UTC)
)

func newRefreshStore(t *testing.T) (*auth.RefreshStore, *pgxpool.Pool, *time.Time) {
	t.Helper()
	pool := pgtest.StartPostgres(t, pgtest.Options{Migrate: authdb.Migrate})
	store := auth.NewRefreshStore(pool)
	now := time.Date(2026, 10, 19, 12, 0, 0, 0, time.UTC)
	store.Now = func() time.Time { return now }
	return store, pool, &now
}

func insertUser(t *testing.T, pool *pgxpool.Pool, email string) string {
	t.Helper()
	var id string
	err := pool.QueryRow(context.Background(),
		`INSERT INTO users (id, email, password_hash, role)
		 VALUES (gen_random_uuid(), $1, 'x', 'user') RETURNING id::text`, email).Scan(&id)
	if err != nil {
		t.Fatalf("insert user: %v", err)
	}
	return id
}

func insertAuthSession(t *testing.T, pool *pgxpool.Pool, userID string) string {
	t.Helper()
	var id string
	err := pool.QueryRow(context.Background(),
		`INSERT INTO auth_sessions (id, user_id, secret_hash, expires_at)
		 VALUES (gen_random_uuid(), $1, gen_random_uuid()::text::bytea, now() + interval '1 day')
		 RETURNING id::text`, userID).Scan(&id)
	if err != nil {
		t.Fatalf("insert auth session: %v", err)
	}
	return id
}

// insertLogin inserts a user with one auth session and returns both IDs.
func insertLogin(t *testing.T, pool *pgxpool.Pool, email string) (userID, authSessionID string) {
	t.Helper()
	userID = insertUser(t, pool, email)
	return userID, insertAuthSession(t, pool, userID)
}

func create(t *testing.T, store *auth.RefreshStore, userID, clientID, authSessionID string) auth.RefreshToken {
	t.Helper()
	tok, err := store.Create(context.Background(), userID, clientID, authSessionID, testScopes, testAudience, testAuthTime)
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	return tok
}

func authSessionRevoked(t *testing.T, pool *pgxpool.Pool, id string) bool {
	t.Helper()
	var revoked bool
	err := pool.QueryRow(context.Background(),
		`SELECT revoked_at IS NOT NULL FROM auth_sessions WHERE id = $1`, id).Scan(&revoked)
	if err != nil {
		t.Fatalf("read auth session: %v", err)
	}
	return revoked
}

func TestCreateAndRotate(t *testing.T) {
	ctx := context.Background()
	store, pool, _ := newRefreshStore(t)
	userID, authSessionID := insertLogin(t, pool, "a@example.com")

	first := create(t, store, userID, "money-tracker", authSessionID)
	raw, err := base64.RawURLEncoding.DecodeString(first.Token)
	if err != nil {
		t.Fatalf("token is not base64url: %v", err)
	}
	if len(raw) != 32 {
		t.Fatalf("token has %d bytes, want 32", len(raw))
	}
	if first.UserID != userID {
		t.Fatalf("UserID = %q, want %q", first.UserID, userID)
	}

	second, err := store.Rotate(ctx, first.Token)
	if err != nil {
		t.Fatalf("Rotate: %v", err)
	}
	if second.Token == first.Token {
		t.Fatal("Rotate returned the same token")
	}
	if second.UserID != userID || second.SessionID != first.SessionID {
		t.Fatalf("Rotate changed user or family: %+v vs %+v", second, first)
	}
	if second.ClientID != "money-tracker" || second.AuthSessionID != authSessionID {
		t.Fatalf("Rotate changed client or auth session: %+v", second)
	}
	if !slices.Equal(second.Scopes, testScopes) || !slices.Equal(second.Audience, testAudience) {
		t.Fatalf("Rotate changed scopes or audience: %v %v", second.Scopes, second.Audience)
	}
	if !second.AuthTime.Equal(testAuthTime) {
		t.Fatalf("AuthTime = %v, want %v", second.AuthTime, testAuthTime)
	}

	var revoked, replaced bool
	err = pool.QueryRow(ctx,
		`SELECT revoked_at IS NOT NULL, replaced_by IS NOT NULL
		 FROM refresh_tokens WHERE token_hash = sha256(convert_to($1, 'UTF8'))`,
		first.Token).Scan(&revoked, &replaced)
	if err != nil {
		t.Fatalf("select old row by SHA-256 of the token: %v", err)
	}
	if !revoked || !replaced {
		t.Fatalf("old row: revoked=%v replaced=%v, want both true", revoked, replaced)
	}
}

func TestReuseRevokesFamily(t *testing.T) {
	ctx := context.Background()
	store, pool, _ := newRefreshStore(t)
	userID, authSessionID := insertLogin(t, pool, "a@example.com")
	otherAuthSessionID := insertAuthSession(t, pool, userID)

	first := create(t, store, userID, "money-tracker", authSessionID)
	otherClient := create(t, store, userID, "todo-grande", authSessionID)
	otherSession := create(t, store, userID, "money-tracker", otherAuthSessionID)

	second, err := store.Rotate(ctx, first.Token)
	if err != nil {
		t.Fatalf("Rotate: %v", err)
	}

	reused, err := store.Rotate(ctx, first.Token)
	if !errors.Is(err, auth.ErrTokenReused) {
		t.Fatalf("reuse: err = %v, want ErrTokenReused", err)
	}
	if reused.UserID != userID || reused.AuthSessionID != authSessionID || reused.Token != "" {
		t.Fatalf("reuse: got user %q, auth session %q, token %q; want the owner and no token",
			reused.UserID, reused.AuthSessionID, reused.Token)
	}
	if _, err := store.Rotate(ctx, second.Token); !errors.Is(err, auth.ErrTokenRevoked) {
		t.Fatalf("newest token of a reused family: err = %v, want ErrTokenRevoked", err)
	}
	if _, err := store.Rotate(ctx, otherClient.Token); !errors.Is(err, auth.ErrTokenRevoked) {
		t.Fatalf("other client in the same auth session: err = %v, want ErrTokenRevoked", err)
	}
	if !authSessionRevoked(t, pool, authSessionID) {
		t.Fatal("auth session of the reused token is not revoked")
	}

	var active int
	if err := pool.QueryRow(ctx,
		`SELECT count(*) FROM refresh_tokens WHERE family_id = $1 AND revoked_at IS NULL`,
		first.SessionID).Scan(&active); err != nil {
		t.Fatalf("count: %v", err)
	}
	if active != 0 {
		t.Fatalf("%d active tokens left in the family, want 0", active)
	}

	if authSessionRevoked(t, pool, otherAuthSessionID) {
		t.Fatal("other auth session of the user was revoked")
	}
	if _, err := store.Rotate(ctx, otherSession.Token); err != nil {
		t.Fatalf("token of another auth session stopped working: %v", err)
	}
}

func TestExpiry(t *testing.T) {
	ctx := context.Background()
	store, pool, now := newRefreshStore(t)
	userID, authSessionID := insertLogin(t, pool, "a@example.com")

	tok := create(t, store, userID, "money-tracker", authSessionID)

	*now = now.Add(89 * 24 * time.Hour)
	tok, err := store.Rotate(ctx, tok.Token)
	if err != nil {
		t.Fatalf("Rotate after 89 days: %v", err)
	}

	*now = now.Add(89 * 24 * time.Hour)
	tok, err = store.Rotate(ctx, tok.Token)
	if err != nil {
		t.Fatalf("Rotate 89 days after the last use: %v", err)
	}

	*now = now.Add(90*24*time.Hour + time.Second)
	if _, err := store.Rotate(ctx, tok.Token); !errors.Is(err, auth.ErrTokenExpired) {
		t.Fatalf("Rotate after 90 days: err = %v, want ErrTokenExpired", err)
	}
}

func TestRotateUnknownToken(t *testing.T) {
	store, _, _ := newRefreshStore(t)
	if _, err := store.Rotate(context.Background(), "bm90LWEtdG9rZW4"); !errors.Is(err, auth.ErrTokenInvalid) {
		t.Fatalf("err = %v, want ErrTokenInvalid", err)
	}
}

func TestRevoke(t *testing.T) {
	ctx := context.Background()
	store, pool, _ := newRefreshStore(t)
	userID, authSessionID := insertLogin(t, pool, "a@example.com")

	logout := create(t, store, userID, "money-tracker", authSessionID)
	if err := store.Revoke(ctx, logout.Token); err != nil {
		t.Fatalf("Revoke: %v", err)
	}
	if _, err := store.Rotate(ctx, logout.Token); !errors.Is(err, auth.ErrTokenRevoked) {
		t.Fatalf("logged out token: err = %v, want ErrTokenRevoked", err)
	}
}

func TestRevokeAuthSession(t *testing.T) {
	ctx := context.Background()
	store, pool, _ := newRefreshStore(t)
	userID, authSessionID := insertLogin(t, pool, "a@example.com")
	otherAuthSessionID := insertAuthSession(t, pool, userID)

	mt := create(t, store, userID, "money-tracker", authSessionID)
	tg := create(t, store, userID, "todo-grande", authSessionID)
	other := create(t, store, userID, "money-tracker", otherAuthSessionID)

	if err := store.RevokeAuthSession(ctx, authSessionID); err != nil {
		t.Fatalf("RevokeAuthSession: %v", err)
	}
	for _, tok := range []auth.RefreshToken{mt, tg} {
		if _, err := store.Rotate(ctx, tok.Token); !errors.Is(err, auth.ErrTokenRevoked) {
			t.Fatalf("token of %s: err = %v, want ErrTokenRevoked", tok.ClientID, err)
		}
	}
	if !authSessionRevoked(t, pool, authSessionID) {
		t.Fatal("auth session is not revoked")
	}
	if _, err := store.Rotate(ctx, other.Token); err != nil {
		t.Fatalf("token of another auth session stopped working: %v", err)
	}
	if err := store.RevokeAuthSession(ctx, "00000000-0000-0000-0000-000000000000"); err != nil {
		t.Fatalf("unknown auth session: %v", err)
	}
}

func TestRevokeAllForUser(t *testing.T) {
	ctx := context.Background()
	store, pool, _ := newRefreshStore(t)
	alice, aliceSession := insertLogin(t, pool, "a@example.com")
	bob, bobSession := insertLogin(t, pool, "b@example.com")

	a1 := create(t, store, alice, "money-tracker", aliceSession)
	a2 := create(t, store, alice, "todo-grande", aliceSession)
	b1 := create(t, store, bob, "money-tracker", bobSession)

	if err := store.RevokeAllForUser(ctx, alice); err != nil {
		t.Fatalf("RevokeAllForUser: %v", err)
	}
	for _, tok := range []auth.RefreshToken{a1, a2} {
		if _, err := store.Rotate(ctx, tok.Token); !errors.Is(err, auth.ErrTokenRevoked) {
			t.Fatalf("alice token: err = %v, want ErrTokenRevoked", err)
		}
	}
	if _, err := store.Rotate(ctx, b1.Token); err != nil {
		t.Fatalf("bob token stopped working: %v", err)
	}
}

func disableUser(t *testing.T, pool *pgxpool.Pool, userID string) {
	t.Helper()
	if _, err := pool.Exec(context.Background(), `UPDATE users SET disabled_at = now() WHERE id = $1`, userID); err != nil {
		t.Fatalf("disable user: %v", err)
	}
}

func TestCreateRefusesDisabledUser(t *testing.T) {
	ctx := context.Background()
	store, pool, _ := newRefreshStore(t)
	userID, authSessionID := insertLogin(t, pool, "a@example.com")
	disableUser(t, pool, userID)

	_, err := store.Create(ctx, userID, "money-tracker", authSessionID, testScopes, testAudience, testAuthTime)
	if !errors.Is(err, auth.ErrUserDisabled) {
		t.Fatalf("Create = %v, want ErrUserDisabled", err)
	}
	var tokens int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM refresh_tokens WHERE user_id = $1`, userID).Scan(&tokens); err != nil {
		t.Fatal(err)
	}
	if tokens != 0 {
		t.Errorf("refresh tokens = %d, want 0", tokens)
	}
}

func TestRotateRefusesDisabledUser(t *testing.T) {
	ctx := context.Background()
	store, pool, _ := newRefreshStore(t)
	userID, authSessionID := insertLogin(t, pool, "a@example.com")
	first := create(t, store, userID, "money-tracker", authSessionID)
	disableUser(t, pool, userID)

	if _, err := store.Rotate(ctx, first.Token); !errors.Is(err, auth.ErrUserDisabled) {
		t.Fatalf("Rotate = %v, want ErrUserDisabled", err)
	}
	var replaced bool
	err := pool.QueryRow(ctx,
		`SELECT replaced_by IS NOT NULL FROM refresh_tokens WHERE token_hash = sha256(convert_to($1, 'UTF8'))`,
		first.Token).Scan(&replaced)
	if err != nil {
		t.Fatal(err)
	}
	if replaced {
		t.Error("the token was replaced")
	}
}

func TestRevokeOtherAuthSessions(t *testing.T) {
	ctx := context.Background()
	store, pool, _ := newRefreshStore(t)
	alice, s1 := insertLogin(t, pool, "a@example.com")
	s2 := insertAuthSession(t, pool, alice)
	s3 := insertAuthSession(t, pool, alice)
	bob, bobSession := insertLogin(t, pool, "b@example.com")

	t1 := create(t, store, alice, "money-tracker", s1)
	t2 := create(t, store, alice, "money-tracker", s2)
	t3 := create(t, store, alice, "todo-grande", s3)
	b1 := create(t, store, bob, "money-tracker", bobSession)

	n, err := store.RevokeOtherAuthSessions(ctx, alice, s1)
	if err != nil {
		t.Fatalf("RevokeOtherAuthSessions: %v", err)
	}
	if n != 2 {
		t.Errorf("revoked %d sessions, want 2", n)
	}
	for _, id := range []string{s2, s3} {
		if !authSessionRevoked(t, pool, id) {
			t.Errorf("auth session %s is not revoked", id)
		}
	}
	for _, tok := range []auth.RefreshToken{t2, t3} {
		if _, err := store.Rotate(ctx, tok.Token); !errors.Is(err, auth.ErrTokenRevoked) {
			t.Errorf("token of another session: err = %v, want ErrTokenRevoked", err)
		}
	}
	if authSessionRevoked(t, pool, s1) || authSessionRevoked(t, pool, bobSession) {
		t.Fatal("the kept session or the session of another user was revoked")
	}
	for _, tok := range []auth.RefreshToken{t1, b1} {
		if _, err := store.Rotate(ctx, tok.Token); err != nil {
			t.Errorf("token of a kept session stopped working: %v", err)
		}
	}
}
