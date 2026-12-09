// Package admin has the admin commands of auth-server.
package admin

import (
	"context"
	"encoding/base32"
	"errors"
	"fmt"
	"io"
	"net/url"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/KaloyanYosifov/auth/internal/auth"
	"github.com/KaloyanYosifov/auth/internal/users"
	"github.com/KaloyanYosifov/auth/secretbox"
)

// Admin runs the admin commands on the auth-db pool and prints to out.
type Admin struct {
	pool       *pgxpool.Pool
	out        io.Writer
	issuer     string
	totpEncKey []byte
	users      *users.Store
	refresh    *auth.RefreshStore
	now        func() time.Time
}

// New returns the admin commands. totpEncKey is needed only to seal a TOTP secret.
func New(pool *pgxpool.Pool, out io.Writer, issuer string, totpEncKey []byte) *Admin {
	return &Admin{
		pool:       pool,
		out:        out,
		issuer:     strings.TrimRight(issuer, "/"),
		totpEncKey: totpEncKey,
		users:      users.NewStore(pool),
		refresh:    auth.NewRefreshStore(pool),
		now:        time.Now,
	}
}

// Invite creates an invite for a new user and prints its link.
func (a *Admin) Invite(ctx context.Context, email string) error {
	token, err := a.users.CreateInvite(ctx, email, "user")
	if err != nil {
		return err
	}
	return a.printInviteLink(token)
}

// ResetTOTP removes the TOTP of the user, ends all its sessions and prints a new invite link.
func (a *Admin) ResetTOTP(ctx context.Context, email string) error {
	token, err := a.users.ResetTOTP(ctx, email)
	if err != nil {
		return err
	}
	userID, err := a.users.UserIDByEmail(ctx, email)
	if err != nil {
		return err
	}
	if _, err := a.revokeSessions(ctx, userID); err != nil {
		return err
	}
	return a.printInviteLink(token)
}

// RevokeSessions ends all auth sessions and refresh tokens of the user and prints the count of sessions.
func (a *Admin) RevokeSessions(ctx context.Context, email string) error {
	userID, err := a.users.UserIDByEmail(ctx, email)
	if err != nil {
		return err
	}
	n, err := a.revokeSessions(ctx, userID)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(a.out, "revoked sessions: %d\n", n)
	return err
}

func (a *Admin) revokeSessions(ctx context.Context, userID string) (int64, error) {
	tag, err := a.pool.Exec(ctx,
		`UPDATE auth_sessions SET revoked_at = $2 WHERE user_id = $1 AND revoked_at IS NULL`,
		userID, a.now())
	if err != nil {
		return 0, fmt.Errorf("revoke auth sessions: %w", err)
	}
	if err := a.refresh.RevokeAllForUser(ctx, userID); err != nil {
		return 0, err
	}
	return tag.RowsAffected(), nil
}

// CreateUser adds an active user for a test stack and prints its ID. It
// works only when the issuer is a localhost URL. An empty totpSecret gives a
// user that can log in only with DISABLE_TOTP.
func (a *Admin) CreateUser(ctx context.Context, email, password, totpSecret string) error {
	if !isLocalhostURL(a.issuer) {
		return errors.New("create-user is allowed only when AUTH_ISSUER is a localhost URL")
	}
	email = strings.TrimSpace(email)
	if email == "" || password == "" {
		return errors.New("email and password are required")
	}
	if totpSecret != "" {
		if _, err := base32.StdEncoding.WithPadding(base32.NoPadding).
			DecodeString(strings.TrimRight(strings.ToUpper(totpSecret), "=")); err != nil {
			return fmt.Errorf("totp secret is not base32: %w", err)
		}
	}
	hash, err := auth.HashPassword(password)
	if err != nil {
		return err
	}
	id := uuid.NewString()
	var sealed []byte
	if totpSecret != "" {
		if sealed, err = secretbox.Seal(a.totpEncKey, []byte(totpSecret), id); err != nil {
			return fmt.Errorf("seal totp secret: %w", err)
		}
	}
	_, err = a.pool.Exec(ctx,
		`INSERT INTO users (id, email, password_hash, totp_secret_enc, totp_enabled, role)
		 VALUES ($1, $2, $3, $4, true, 'user')`, id, email, hash, sealed)
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "23505" {
		return fmt.Errorf("a user with email %s already exists", email)
	}
	if err != nil {
		return fmt.Errorf("insert user: %w", err)
	}
	_, err = fmt.Fprintln(a.out, id)
	return err
}

func (a *Admin) printInviteLink(token string) error {
	_, err := fmt.Fprintf(a.out, "%s/invite?token=%s\n", a.issuer, url.QueryEscape(token))
	return err
}

func isLocalhostURL(s string) bool {
	u, err := url.Parse(s)
	if err != nil {
		return false
	}
	switch u.Hostname() {
	case "localhost", "127.0.0.1", "::1":
		return true
	}
	return false
}
