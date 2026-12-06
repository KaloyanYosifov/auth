package syncupload_test

import (
	"context"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/KaloyanYosifov/go-shares/syncupload"
)

// raceWithDelete applies a DELETE of id in one open transaction, then starts
// op in a second transaction, which blocks on the row lock. It commits the
// DELETE first and returns the result of op after its commit.
func raceWithDelete(t *testing.T, pool *pgxpool.Pool, reg syncupload.Registry, userID, table, id string, op syncupload.Op) syncupload.Result {
	t.Helper()
	ctx := context.Background()

	delTx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = delTx.Rollback(ctx) }()
	res, err := syncupload.ApplyOp(ctx, delTx, reg, userID, del(table, id))
	if err != nil {
		t.Fatal(err)
	}
	wantStatus(t, res, syncupload.Applied, "")

	type outcome struct {
		res syncupload.Result
		err error
	}
	done := make(chan outcome, 1)
	go func() {
		tx, err := pool.Begin(ctx)
		if err != nil {
			done <- outcome{err: err}
			return
		}
		defer func() { _ = tx.Rollback(ctx) }()
		res, err := syncupload.ApplyOp(ctx, tx, reg, userID, op)
		if err == nil {
			err = tx.Commit(ctx)
		}
		done <- outcome{res, err}
	}()

	// Wait until the second transaction waits for the lock of the DELETE.
	deadline := time.Now().Add(10 * time.Second)
	for {
		var waiting int
		err := pool.QueryRow(ctx,
			`SELECT count(*) FROM pg_stat_activity WHERE wait_event_type = 'Lock' AND datname = current_database()`).
			Scan(&waiting)
		if err != nil {
			t.Fatal(err)
		}
		if waiting > 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the second op did not wait for the DELETE")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if err := delTx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	out := <-done
	if out.err != nil {
		t.Fatal(out.err)
	}
	return out.res
}

func TestDeleteWinsConcurrent(t *testing.T) {
	pool := startPostgres(t)
	reg := testRegistry()
	a := seedUser(t, pool, "owner@example.com")

	t.Run("put_during_delete_is_ignored", func(t *testing.T) {
		id := newID(t, pool)
		wantStatus(t, apply(t, pool, reg, a, put("notes", id, data(t, `{"user_id":%q,"body":"one"}`, a))), syncupload.Applied, "")
		res := raceWithDelete(t, pool, reg, a, "notes", id, put("notes", id, data(t, `{"user_id":%q,"body":"two"}`, a)))
		wantStatus(t, res, syncupload.Ignored, "")
		if n := rowCount(t, pool, `SELECT count(*) FROM notes WHERE id = $1`, id); n != 0 {
			t.Errorf("rows = %d, want 0: the deleted record came back", n)
		}
	})

	t.Run("patch_during_delete_is_ignored", func(t *testing.T) {
		id := newID(t, pool)
		wantStatus(t, apply(t, pool, reg, a, put("notes", id, data(t, `{"user_id":%q,"body":"one"}`, a))), syncupload.Applied, "")
		res := raceWithDelete(t, pool, reg, a, "notes", id, patch("notes", id, data(t, `{"body":"two"}`)))
		wantStatus(t, res, syncupload.Ignored, "")
	})

	t.Run("patch_item_during_delete_is_ignored", func(t *testing.T) {
		list, id := newID(t, pool), newID(t, pool)
		addMember(t, pool, list, a)
		wantStatus(t, apply(t, pool, reg, a, put("items", id, data(t, `{"list_id":%q,"title":"Milk"}`, list))), syncupload.Applied, "")
		res := raceWithDelete(t, pool, reg, a, "items", id, patch("items", id, data(t, `{"title":"Bread"}`)))
		wantStatus(t, res, syncupload.Ignored, "")
	})
}
