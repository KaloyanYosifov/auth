package login

import (
	"context"
	"errors"

	"github.com/KaloyanYosifov/auth/internal/auth"
	"github.com/KaloyanYosifov/auth/secretbox"
)

var errSetupIncomplete = errors.New("totp is not set up")

// checkSecondFactor checks a TOTP code or, if code is empty, a recovery
// code. A match is stored (last TOTP step or used_at) in the same
// transaction, so the same code never works two times. The lock check and a
// failure are also in this transaction, so that concurrent guesses cannot
// pass the lock. It returns auth.ErrLocked for a locked user.
func (h *Handler) checkSecondFactor(ctx context.Context, userID, code, recoveryCode string) (bool, error) {
	tx, err := h.pool.Begin(ctx)
	if err != nil {
		return false, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if err := h.lockout.CheckLockedTx(ctx, tx, userID); err != nil {
		return false, err
	}
	var (
		sealed   []byte
		enabled  bool
		lastStep int64
	)
	err = tx.QueryRow(ctx,
		`SELECT totp_secret_enc, totp_enabled, COALESCE(totp_last_step, 0)
		 FROM users WHERE id = $1`, userID).Scan(&sealed, &enabled, &lastStep)
	if err != nil {
		return false, err
	}
	if !enabled || sealed == nil {
		return false, errSetupIncomplete
	}
	fail := func() (bool, error) {
		if err := h.lockout.RecordFailureTx(ctx, tx, userID); err != nil {
			return false, err
		}
		return false, tx.Commit(ctx)
	}

	if code != "" {
		secret, err := secretbox.Open(h.totpKey, sealed, userID)
		if err != nil {
			return false, err
		}
		step, ok := auth.Verify(string(secret), code, h.now(), lastStep)
		if !ok {
			return fail()
		}
		if _, err := tx.Exec(ctx, `UPDATE users SET totp_last_step = $2 WHERE id = $1`, userID, step); err != nil {
			return false, err
		}
	} else {
		tag, err := tx.Exec(ctx,
			`UPDATE recovery_codes SET used_at = $3
			 WHERE user_id = $1 AND code_hash = $2 AND used_at IS NULL`,
			userID, auth.HashRecoveryCode(recoveryCode), h.now())
		if err != nil {
			return false, err
		}
		if tag.RowsAffected() == 0 {
			return fail()
		}
	}
	return true, tx.Commit(ctx)
}
