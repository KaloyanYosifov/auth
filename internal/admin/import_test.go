package admin

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/KaloyanYosifov/auth/internal/auth"
	"github.com/KaloyanYosifov/auth/secretbox"
)

// moneyTrackerSchema is the users and recovery_codes tables of the
// money-tracker database.
const moneyTrackerSchema = `
DROP TABLE IF EXISTS auth_requests, refresh_tokens, auth_sessions, recovery_codes, invites, users CASCADE;

CREATE TABLE users (
    id              uuid PRIMARY KEY,
    email           citext NOT NULL UNIQUE,
    password_hash   text NOT NULL,
    totp_secret_enc bytea,
    totp_enabled    boolean NOT NULL DEFAULT false,
    totp_last_step  bigint,
    role            text NOT NULL CHECK (role IN ('admin', 'user')),
    failed_logins   integer NOT NULL DEFAULT 0,
    locked_until    timestamptz,
    created_at      timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE recovery_codes (
    user_id   uuid NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    code_hash bytea NOT NULL,
    used_at   timestamptz,
    PRIMARY KEY (user_id, code_hash)
);`

const importPassword = "an imported test password"

// source is a seeded money-tracker database.
type source struct {
	dsn, userID, email, secret string
	passwordHash               string
	recoveryCodes              []string
}

func newSource(t *testing.T, totpKey []byte) source {
	t.Helper()
	ctx := context.Background()
	pool := newPool(t)
	if _, err := pool.Exec(ctx, moneyTrackerSchema); err != nil {
		t.Fatalf("source schema: %v", err)
	}
	s := source{dsn: pool.Config().ConnString(), userID: uuid.NewString(), email: "imported@example.com"}
	var err error
	if s.passwordHash, err = auth.HashPassword(importPassword); err != nil {
		t.Fatal(err)
	}
	if s.secret, _, err = auth.NewTOTPSecret("test", s.email); err != nil {
		t.Fatal(err)
	}
	sealed, err := secretbox.Seal(totpKey, []byte(s.secret), s.userID)
	if err != nil {
		t.Fatal(err)
	}
	_, err = pool.Exec(ctx,
		`INSERT INTO users (id, email, password_hash, totp_secret_enc, totp_enabled, role, failed_logins)
		 VALUES ($1, $2, $3, $4, true, 'user', 2)`, s.userID, s.email, s.passwordHash, sealed)
	if err != nil {
		t.Fatalf("seed user: %v", err)
	}
	codes, hashes, err := auth.GenerateRecoveryCodes()
	if err != nil {
		t.Fatal(err)
	}
	s.recoveryCodes = codes[:2]
	for _, h := range hashes[:2] {
		if _, err := pool.Exec(ctx, `INSERT INTO recovery_codes (user_id, code_hash) VALUES ($1, $2)`, s.userID, h); err != nil {
			t.Fatalf("seed recovery code: %v", err)
		}
	}
	return s
}

func count(t *testing.T, pool *pgxpool.Pool, table string) int {
	t.Helper()
	var n int
	if err := pool.QueryRow(context.Background(), `SELECT count(*) FROM `+table).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestImportCopiesUsers(t *testing.T) {
	key := randomBytes(t, 32)
	src := newSource(t, key)
	pool := newPool(t)

	var out bytes.Buffer
	if err := New(pool, &out, testIssuer, key).ImportMoneyTracker(context.Background(), src.dsn); err != nil {
		t.Fatalf("ImportMoneyTracker: %v", err)
	}
	var email, hash string
	var failed int
	err := pool.QueryRow(context.Background(),
		`SELECT email::text, password_hash, failed_logins FROM users WHERE id = $1`, src.userID).
		Scan(&email, &hash, &failed)
	if err != nil {
		t.Fatalf("read imported user: %v", err)
	}
	if email != src.email || hash != src.passwordHash || failed != 0 {
		t.Fatalf("user = %q %q %d", email, hash, failed)
	}
	if got := strings.TrimSpace(out.String()); got != "users: 1/1, recovery_codes: 2/2" {
		t.Fatalf("output = %q", got)
	}
}

func TestImportThenLogin(t *testing.T) {
	key := randomBytes(t, 32)
	src := newSource(t, key)
	pool := newPool(t)
	srv := startServer(t, pool, key)

	if err := New(pool, &bytes.Buffer{}, srv.issuer, key).ImportMoneyTracker(context.Background(), src.dsn); err != nil {
		t.Fatalf("ImportMoneyTracker: %v", err)
	}
	if sub := srv.login(src.email, importPassword, "/login/totp", "code", totpCode(t, src.secret)); sub != src.userID {
		t.Fatalf("TOTP login: sub = %q, want %q", sub, src.userID)
	}
	if sub := srv.login(src.email, importPassword, "/login/recovery", "recovery_code", src.recoveryCodes[0]); sub != src.userID {
		t.Fatalf("recovery login: sub = %q, want %q", sub, src.userID)
	}
}

func TestImportIdempotent(t *testing.T) {
	key := randomBytes(t, 32)
	src := newSource(t, key)
	pool := newPool(t)
	a := New(pool, &bytes.Buffer{}, testIssuer, key)
	if err := a.ImportMoneyTracker(context.Background(), src.dsn); err != nil {
		t.Fatalf("first import: %v", err)
	}

	var out bytes.Buffer
	if err := New(pool, &out, testIssuer, key).ImportMoneyTracker(context.Background(), src.dsn); err != nil {
		t.Fatalf("second import: %v", err)
	}
	if got := strings.TrimSpace(out.String()); got != "users: 0/1, recovery_codes: 0/2" {
		t.Fatalf("output = %q", got)
	}
}

func TestImportEmailConflict(t *testing.T) {
	key := randomBytes(t, 32)
	src := newSource(t, key)
	pool := newPool(t)
	insertUser(t, pool, src.email)

	err := New(pool, &bytes.Buffer{}, testIssuer, key).ImportMoneyTracker(context.Background(), src.dsn)
	if err == nil || !strings.Contains(err.Error(), src.email) {
		t.Fatalf("error = %v, want one that names %s", err, src.email)
	}
	if n := count(t, pool, "users"); n != 1 {
		t.Fatalf("users has %d rows, want 1", n)
	}
	if n := count(t, pool, "recovery_codes"); n != 0 {
		t.Fatalf("recovery_codes has %d rows, want 0", n)
	}
}
