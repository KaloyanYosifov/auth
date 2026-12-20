package auth_test

import (
	"context"
	"errors"
	"sync"
	"testing"

	"github.com/KaloyanYosifov/auth/internal/auth"
	"github.com/KaloyanYosifov/auth/internal/authdb"
	"github.com/KaloyanYosifov/auth/pgtest"
)

// Concurrent wrong passwords must not get more than MaxFailedLogins tries
// before the lock.
func TestLockoutConcurrentPasswords(t *testing.T) {
	ctx := context.Background()
	pool := pgtest.StartPostgres(t, pgtest.Options{Migrate: authdb.Migrate})
	lockout := auth.NewLockout(pool)
	hash, err := auth.HashPassword("correct horse battery")
	if err != nil {
		t.Fatal(err)
	}
	userID := insertUser(t, pool, "race@example.com")

	const n = 10
	errs := make([]error, n)
	var wg sync.WaitGroup
	for i := range n {
		wg.Go(func() { errs[i] = lockout.CheckPassword(ctx, userID, "wrong password!", hash) })
	}
	wg.Wait()

	var bad, locked int
	for _, err := range errs {
		switch {
		case errors.Is(err, auth.ErrBadPassword):
			bad++
		case errors.Is(err, auth.ErrLocked):
			locked++
		default:
			t.Fatalf("unexpected error: %v", err)
		}
	}
	if bad != auth.MaxFailedLogins || locked != n-auth.MaxFailedLogins {
		t.Errorf("bad = %d, locked = %d, want %d and %d", bad, locked, auth.MaxFailedLogins, n-auth.MaxFailedLogins)
	}
}

// CheckPassword counts each attempt before the slow check. A correct
// password must take that count back, also when it is the attempt that would
// lock the user.
func TestLockoutCorrectPasswordTakesBackFailure(t *testing.T) {
	ctx := context.Background()
	pool := pgtest.StartPostgres(t, pgtest.Options{Migrate: authdb.Migrate})
	lockout := auth.NewLockout(pool)
	const password = "correct horse battery"
	hash, err := auth.HashPassword(password)
	if err != nil {
		t.Fatal(err)
	}
	userID := insertUser(t, pool, "undo@example.com")

	if err := lockout.CheckPassword(ctx, userID, password, hash); err != nil {
		t.Fatalf("correct password: %v", err)
	}
	if u := readLockout(t, pool, userID); u.failedLogins != 0 || u.lockedUntil != nil {
		t.Fatalf("after success: failed_logins = %d, locked_until = %v", u.failedLogins, u.lockedUntil)
	}

	for range auth.MaxFailedLogins - 1 {
		if err := lockout.CheckPassword(ctx, userID, "wrong password!", hash); !errors.Is(err, auth.ErrBadPassword) {
			t.Fatalf("wrong password: err = %v", err)
		}
	}
	if err := lockout.CheckPassword(ctx, userID, password, hash); err != nil {
		t.Fatalf("correct password on the last try: %v", err)
	}
	if u := readLockout(t, pool, userID); u.failedLogins != auth.MaxFailedLogins-1 || u.lockedUntil != nil {
		t.Fatalf("after last-try success: failed_logins = %d, locked_until = %v", u.failedLogins, u.lockedUntil)
	}
	if err := lockout.CheckPassword(ctx, userID, "wrong password!", hash); !errors.Is(err, auth.ErrBadPassword) {
		t.Fatalf("wrong password: err = %v", err)
	}
	if err := lockout.Check(ctx, userID); !errors.Is(err, auth.ErrLocked) {
		t.Fatalf("Check after %d failures: err = %v, want ErrLocked", auth.MaxFailedLogins, err)
	}
}
