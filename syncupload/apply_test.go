package syncupload_test

import (
	"context"
	"errors"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/KaloyanYosifov/go-shares/syncupload"
)

// rulesFunc is a Rules with a Check function and no error mapping.
type rulesFunc func(ctx context.Context, tx pgx.Tx, userID string, op syncupload.Op) (*syncupload.Result, error)

func (f rulesFunc) Check(ctx context.Context, tx pgx.Tx, userID string, op syncupload.Op) (*syncupload.Result, error) {
	return f(ctx, tx, userID, op)
}

func (rulesFunc) MapPgError(string, *pgconn.PgError) *syncupload.Result { return nil }

type failingValidator struct{}

func (failingValidator) ValidatePut(string, map[string]any) error   { return errors.New("bad put") }
func (failingValidator) ValidatePatch(string, map[string]any) error { return errors.New("bad patch") }

func noteBody(t *testing.T, pool interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}, id string) string {
	t.Helper()
	var body string
	if err := pool.QueryRow(context.Background(), `SELECT body FROM notes WHERE id = $1`, id).Scan(&body); err != nil {
		t.Fatal(err)
	}
	return body
}

func TestUnknownTableRejected(t *testing.T) {
	pool := startPostgres(t)
	a := seedUser(t, pool, "owner@example.com")
	res := apply(t, pool, testRegistry(), a, put("secrets", newID(t, pool), data(t, `{"body":"x"}`)))
	wantStatus(t, res, syncupload.Rejected, "unknown_table")
}

func TestOwnerScopePutPatchDelete(t *testing.T) {
	pool := startPostgres(t)
	reg := testRegistry()
	a := seedUser(t, pool, "owner@example.com")
	id := newID(t, pool)

	wantStatus(t, apply(t, pool, reg, a, put("notes", id, data(t, `{"user_id":%q,"body":"one"}`, a))), syncupload.Applied, "")
	wantStatus(t, apply(t, pool, reg, a, patch("notes", id, data(t, `{"body":"two"}`))), syncupload.Applied, "")
	if got := noteBody(t, pool, id); got != "two" {
		t.Fatalf("body = %q, want two", got)
	}
	wantStatus(t, apply(t, pool, reg, a, del("notes", id)), syncupload.Applied, "")
	if n := rowCount(t, pool, `SELECT count(*) FROM notes WHERE id = $1`, id); n != 0 {
		t.Fatalf("notes rows = %d, want 0", n)
	}
	if n := rowCount(t, pool,
		`SELECT count(*) FROM deleted_records WHERE table_name = 'notes' AND id = $1 AND user_id = $2`, id, a); n != 1 {
		t.Fatalf("tombstones = %d, want 1", n)
	}
	// A later PUT of the deleted record is ignored.
	wantStatus(t, apply(t, pool, reg, a, put("notes", id, data(t, `{"user_id":%q,"body":"again"}`, a))), syncupload.Ignored, "")
}

func TestOwnerScopeForbidden(t *testing.T) {
	pool := startPostgres(t)
	reg := testRegistry()
	a := seedUser(t, pool, "owner@example.com")
	b := seedUser(t, pool, "other@example.com")

	wantStatus(t, apply(t, pool, reg, a, put("notes", newID(t, pool), data(t, `{"user_id":%q,"body":"x"}`, b))),
		syncupload.Rejected, "forbidden")

	id := newID(t, pool)
	wantStatus(t, apply(t, pool, reg, b, put("notes", id, data(t, `{"user_id":%q,"body":"b's"}`, b))), syncupload.Applied, "")
	wantStatus(t, apply(t, pool, reg, a, patch("notes", id, data(t, `{"body":"stolen"}`))), syncupload.Rejected, "forbidden")
	wantStatus(t, apply(t, pool, reg, a, put("notes", id, data(t, `{"user_id":%q,"body":"stolen"}`, a))), syncupload.Rejected, "forbidden")
	wantStatus(t, apply(t, pool, reg, a, del("notes", id)), syncupload.Rejected, "forbidden")
	if got := noteBody(t, pool, id); got != "b's" {
		t.Fatalf("body = %q, want b's", got)
	}
}

func TestCustomScopeMember(t *testing.T) {
	pool := startPostgres(t)
	reg := testRegistry()
	a := seedUser(t, pool, "owner@example.com")
	list := newID(t, pool)
	addMember(t, pool, list, a)
	id := newID(t, pool)

	wantStatus(t, apply(t, pool, reg, a, put("items", id, data(t, `{"list_id":%q,"title":"Milk"}`, list))), syncupload.Applied, "")
	wantStatus(t, apply(t, pool, reg, a, patch("items", id, data(t, `{"title":"Oat milk"}`))), syncupload.Applied, "")
	var title string
	if err := pool.QueryRow(context.Background(), `SELECT title FROM items WHERE id = $1`, id).Scan(&title); err != nil {
		t.Fatal(err)
	}
	if title != "Oat milk" {
		t.Fatalf("title = %q, want Oat milk", title)
	}
	wantStatus(t, apply(t, pool, reg, a, del("items", id)), syncupload.Applied, "")
	if n := rowCount(t, pool, `SELECT count(*) FROM deleted_records WHERE table_name = 'items' AND id = $1`, id); n != 1 {
		t.Fatalf("tombstones = %d, want 1", n)
	}
}

func TestCustomScopeNonMember(t *testing.T) {
	pool := startPostgres(t)
	reg := testRegistry()
	a := seedUser(t, pool, "owner@example.com")
	b := seedUser(t, pool, "other@example.com")
	mine, theirs := newID(t, pool), newID(t, pool)
	addMember(t, pool, mine, a)
	addMember(t, pool, theirs, b)

	wantStatus(t, apply(t, pool, reg, a, put("items", newID(t, pool), data(t, `{"list_id":%q,"title":"x"}`, theirs))),
		syncupload.Rejected, "forbidden")

	id := newID(t, pool)
	wantStatus(t, apply(t, pool, reg, a, put("items", id, data(t, `{"list_id":%q,"title":"Milk"}`, mine))), syncupload.Applied, "")
	wantStatus(t, apply(t, pool, reg, a, patch("items", id, data(t, `{"list_id":%q}`, theirs))), syncupload.Rejected, "forbidden")

	// An item of a list that the user is not a member of cannot change.
	other := newID(t, pool)
	wantStatus(t, apply(t, pool, reg, b, put("items", other, data(t, `{"list_id":%q,"title":"Bread"}`, theirs))), syncupload.Applied, "")
	wantStatus(t, apply(t, pool, reg, a, patch("items", other, data(t, `{"title":"stolen"}`))), syncupload.Rejected, "forbidden")
	wantStatus(t, apply(t, pool, reg, a, put("items", other, data(t, `{"list_id":%q,"title":"stolen"}`, mine))), syncupload.Rejected, "forbidden")
	wantStatus(t, apply(t, pool, reg, a, del("items", other)), syncupload.Rejected, "forbidden")
	if n := rowCount(t, pool, `SELECT count(*) FROM items WHERE id = $1 AND list_id = $2 AND title = 'Bread'`, other, theirs); n != 1 {
		t.Fatal("the item of the other list changed")
	}
}

func TestTableModes(t *testing.T) {
	pool := startPostgres(t)
	a := seedUser(t, pool, "owner@example.com")
	id := newID(t, pool)
	wantStatus(t, apply(t, pool, testRegistry(), a, put("notes", id, data(t, `{"user_id":%q,"body":"x"}`, a))), syncupload.Applied, "")

	withMode := func(m syncupload.Mode) syncupload.Registry {
		reg := testRegistry()
		notes := reg.Tables["notes"]
		notes.Mode = m
		reg.Tables["notes"] = notes
		return reg
	}

	patchOnly := withMode(syncupload.PatchOnly)
	wantStatus(t, apply(t, pool, patchOnly, a, put("notes", id, data(t, `{"user_id":%q,"body":"y"}`, a))), syncupload.Rejected, "not_allowed")
	wantStatus(t, apply(t, pool, patchOnly, a, del("notes", id)), syncupload.Rejected, "not_allowed")
	wantStatus(t, apply(t, pool, patchOnly, a, patch("notes", id, data(t, `{"body":"y"}`))), syncupload.Applied, "")

	putOnly := withMode(syncupload.PutOnly)
	wantStatus(t, apply(t, pool, putOnly, a, patch("notes", id, data(t, `{"body":"z"}`))), syncupload.Rejected, "not_allowed")
	wantStatus(t, apply(t, pool, putOnly, a, put("notes", id, data(t, `{"user_id":%q,"body":"z"}`, a))), syncupload.Applied, "")
}

func TestRulesHookRejects(t *testing.T) {
	pool := startPostgres(t)
	a := seedUser(t, pool, "owner@example.com")
	reg := testRegistry()
	reg.Rules = rulesFunc(func(_ context.Context, _ pgx.Tx, _ string, op syncupload.Op) (*syncupload.Result, error) {
		if op.Data["body"] == "bad" {
			return &syncupload.Result{Status: syncupload.Rejected, Code: "bad_body", Message: "body is bad"}, nil
		}
		return nil, nil
	})
	id := newID(t, pool)
	res := apply(t, pool, reg, a, put("notes", id, data(t, `{"user_id":%q,"body":"bad"}`, a)))
	if res.Status != syncupload.Rejected || res.Code != "bad_body" || res.Message != "body is bad" {
		t.Fatalf("result = %+v, want the rejection of the hook", res)
	}
	if n := rowCount(t, pool, `SELECT count(*) FROM notes WHERE id = $1`, id); n != 0 {
		t.Fatal("the rejected note was written")
	}
	wantStatus(t, apply(t, pool, reg, a, put("notes", id, data(t, `{"user_id":%q,"body":"good"}`, a))), syncupload.Applied, "")
}

func TestRulesHookChangesData(t *testing.T) {
	pool := startPostgres(t)
	a := seedUser(t, pool, "owner@example.com")
	reg := testRegistry()
	reg.Rules = rulesFunc(func(_ context.Context, _ pgx.Tx, _ string, op syncupload.Op) (*syncupload.Result, error) {
		op.Data["body"] = "x"
		return nil, nil
	})
	id := newID(t, pool)
	wantStatus(t, apply(t, pool, reg, a, put("notes", id, data(t, `{"user_id":%q,"body":"y"}`, a))), syncupload.Applied, "")
	if got := noteBody(t, pool, id); got != "x" {
		t.Fatalf("body = %q, want x", got)
	}
}

func TestRulesHookIgnored(t *testing.T) {
	pool := startPostgres(t)
	a := seedUser(t, pool, "owner@example.com")
	id := newID(t, pool)
	wantStatus(t, apply(t, pool, testRegistry(), a, put("notes", id, data(t, `{"user_id":%q,"body":"first"}`, a))), syncupload.Applied, "")

	reg := testRegistry()
	reg.Rules = rulesFunc(func(ctx context.Context, tx pgx.Tx, _ string, op syncupload.Op) (*syncupload.Result, error) {
		if _, err := tx.Exec(ctx, `INSERT INTO audit (note_id, body) VALUES ($1, $2)`, op.ID, op.Data["body"]); err != nil {
			return nil, err
		}
		return &syncupload.Result{Status: syncupload.Ignored}, nil
	})
	res := apply(t, pool, reg, a, patch("notes", id, data(t, `{"body":"second"}`)))
	if res.Status == syncupload.Rejected {
		t.Fatalf("result = %+v, want the op accepted", res)
	}
	if got := noteBody(t, pool, id); got != "first" {
		t.Fatalf("body = %q, want first: the ignored op changed the note", got)
	}
	if n := rowCount(t, pool, `SELECT count(*) FROM audit WHERE note_id = $1 AND body = 'second'`, id); n != 1 {
		t.Fatalf("audit rows = %d, want 1: the work of the hook was lost", n)
	}
}

func TestValidatorRejects(t *testing.T) {
	pool := startPostgres(t)
	a := seedUser(t, pool, "owner@example.com")
	reg := testRegistry()
	reg.Validator = failingValidator{}
	wantStatus(t, apply(t, pool, reg, a, put("notes", newID(t, pool), data(t, `{"user_id":%q,"body":"x"}`, a))),
		syncupload.Rejected, "invalid_record")
	wantStatus(t, apply(t, pool, reg, a, patch("notes", newID(t, pool), data(t, `{"body":"x"}`))),
		syncupload.Rejected, "invalid_record")
}
