package login

import (
	"context"
	"errors"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/pquerna/otp/totp"

	"github.com/KaloyanYosifov/auth/internal/auth"
)

// Concurrent wrong TOTP codes must not get more than MaxFailedLogins tries
// before the lock.
func TestLoginTOTPConcurrentGuesses(t *testing.T) {
	e := newEnv(t, false)
	u := e.addUser(t, "a@example.com")

	// A code that matches none of the accepted steps.
	var valid []string
	for d := -1; d <= 1; d++ {
		c, err := totp.GenerateCode(u.secret, e.now.Add(time.Duration(d)*30*time.Second))
		if err != nil {
			t.Fatal(err)
		}
		valid = append(valid, c)
	}
	wrong := "000000"
	for slices.Contains(valid, wrong) {
		wrong = string(rune(wrong[0]+1)) + wrong[1:]
	}

	const n = 15
	oks := make([]bool, n)
	errs := make([]error, n)
	var wg sync.WaitGroup
	for i := range n {
		wg.Go(func() { oks[i], errs[i] = e.handler.checkSecondFactor(context.Background(), u.id, wrong, "") })
	}
	wg.Wait()

	var invalid, locked int
	for i := range n {
		switch {
		case oks[i]:
			t.Fatal("a wrong code passed")
		case errors.Is(errs[i], auth.ErrLocked):
			locked++
		case errs[i] == nil:
			invalid++
		default:
			t.Fatalf("unexpected error: %v", errs[i])
		}
	}
	if invalid != auth.MaxFailedLogins {
		t.Errorf("checked codes = %d, locked = %d, want %d checked codes", invalid, locked, auth.MaxFailedLogins)
	}
}
