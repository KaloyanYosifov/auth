package admin

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

type importUser struct {
	id, email, passwordHash, role string
	totpSecretEnc                 []byte
	totpEnabled                   bool
	totpLastStep                  *int64
	createdAt                     time.Time
}

type importCode struct {
	userID   string
	codeHash []byte
	usedAt   *time.Time
}

// ImportMoneyTracker copies the users and recovery codes of the money-tracker
// database at fromDSN. Rows that exist already are skipped, so a second run
// copies nothing.
func (a *Admin) ImportMoneyTracker(ctx context.Context, fromDSN string) error {
	srcUsers, srcCodes, err := readMoneyTracker(ctx, fromDSN)
	if err != nil {
		return err
	}

	tx, err := a.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var copiedUsers, copiedCodes int64
	for _, u := range srcUsers {
		var otherID string
		err := tx.QueryRow(ctx, `SELECT id::text FROM users WHERE email = $1 AND id <> $2`, u.email, u.id).Scan(&otherID)
		if err == nil {
			return fmt.Errorf("user %s exists in auth-db with another ID (%s)", u.email, otherID)
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return fmt.Errorf("check email %s: %w", u.email, err)
		}
		tag, err := tx.Exec(ctx,
			`INSERT INTO users (id, email, password_hash, totp_secret_enc, totp_enabled, totp_last_step,
			                    role, failed_logins, locked_until, created_at)
			 VALUES ($1, $2, $3, $4, $5, $6, $7, 0, NULL, $8)
			 ON CONFLICT (id) DO NOTHING`,
			u.id, u.email, u.passwordHash, u.totpSecretEnc, u.totpEnabled, u.totpLastStep, u.role, u.createdAt)
		if err != nil {
			return fmt.Errorf("insert user %s: %w", u.email, err)
		}
		copiedUsers += tag.RowsAffected()
	}
	for _, c := range srcCodes {
		tag, err := tx.Exec(ctx,
			`INSERT INTO recovery_codes (user_id, code_hash, used_at) VALUES ($1, $2, $3)
			 ON CONFLICT DO NOTHING`, c.userID, c.codeHash, c.usedAt)
		if err != nil {
			return fmt.Errorf("insert recovery code: %w", err)
		}
		copiedCodes += tag.RowsAffected()
	}
	if err := tx.Commit(ctx); err != nil {
		return err
	}
	_, err = fmt.Fprintf(a.out, "users: %d/%d, recovery_codes: %d/%d\n",
		copiedUsers, len(srcUsers), copiedCodes, len(srcCodes))
	return err
}

// readMoneyTracker reads the users and recovery codes in one read-only transaction.
func readMoneyTracker(ctx context.Context, dsn string) ([]importUser, []importCode, error) {
	conn, err := pgx.Connect(ctx, dsn)
	if err != nil {
		return nil, nil, fmt.Errorf("connect to money-tracker database: %w", err)
	}
	defer func() { _ = conn.Close(ctx) }()
	tx, err := conn.BeginTx(ctx, pgx.TxOptions{AccessMode: pgx.ReadOnly})
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	rows, err := tx.Query(ctx,
		`SELECT id::text, email::text, password_hash, totp_secret_enc, totp_enabled, totp_last_step, role, created_at
		 FROM users ORDER BY created_at, id`)
	if err != nil {
		return nil, nil, fmt.Errorf("read users: %w", err)
	}
	us, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (importUser, error) {
		var u importUser
		err := r.Scan(&u.id, &u.email, &u.passwordHash, &u.totpSecretEnc, &u.totpEnabled, &u.totpLastStep, &u.role, &u.createdAt)
		return u, err
	})
	if err != nil {
		return nil, nil, fmt.Errorf("read users: %w", err)
	}

	rows, err = tx.Query(ctx, `SELECT user_id::text, code_hash, used_at FROM recovery_codes`)
	if err != nil {
		return nil, nil, fmt.Errorf("read recovery codes: %w", err)
	}
	codes, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (importCode, error) {
		var c importCode
		err := r.Scan(&c.userID, &c.codeHash, &c.usedAt)
		return c, err
	})
	if err != nil {
		return nil, nil, fmt.Errorf("read recovery codes: %w", err)
	}
	return us, codes, nil
}
