package syncupload_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/KaloyanYosifov/auth/pgtest"
	"github.com/KaloyanYosifov/auth/syncdb"
	"github.com/KaloyanYosifov/auth/syncupload"
)

// migrate runs the sync migrations and makes the tables of the test app.
// users is minimal because notes and members have a foreign key to it.
// audit is a side table that a rules hook can write.
func migrate(ctx context.Context, pool *pgxpool.Pool) error {
	if err := syncdb.Migrate(ctx, pool); err != nil {
		return err
	}
	_, err := pool.Exec(ctx, `
		CREATE TABLE users (
		    id    uuid PRIMARY KEY DEFAULT gen_random_uuid(),
		    email text NOT NULL UNIQUE
		);
		CREATE TABLE notes (
		    id         uuid PRIMARY KEY,
		    user_id    uuid NOT NULL REFERENCES users (id) ON DELETE CASCADE,
		    body       text NOT NULL,
		    created_at timestamptz NOT NULL DEFAULT now(),
		    updated_at timestamptz NOT NULL DEFAULT now()
		);
		CREATE TABLE members (
		    list_id uuid NOT NULL,
		    user_id uuid NOT NULL REFERENCES users (id) ON DELETE CASCADE,
		    PRIMARY KEY (list_id, user_id)
		);
		CREATE TABLE items (
		    id         uuid PRIMARY KEY,
		    list_id    uuid NOT NULL,
		    title      text NOT NULL,
		    created_at timestamptz NOT NULL DEFAULT now(),
		    updated_at timestamptz NOT NULL DEFAULT now()
		);
		CREATE TABLE audit (
		    note_id uuid NOT NULL,
		    body    text NOT NULL
		);`)
	return err
}

type noteRow struct {
	ID        string `json:"id"`
	UserID    string `json:"user_id"`
	Body      string `json:"body"`
	CreatedAt string `json:"created_at"`
	UpdatedAt string `json:"updated_at"`
}

type itemRow struct {
	ID        string `json:"id"`
	ListID    string `json:"list_id"`
	Title     string `json:"title"`
	CreatedAt string `json:"created_at"`
	UpdatedAt string `json:"updated_at"`
}

// memberScope lets a user change the items of the lists that the user is a member of.
var memberScope = syncupload.CustomScope{
	Where: func(alias, userParam string) string {
		return alias + ".list_id IN (SELECT list_id FROM members WHERE user_id = " + userParam + ")"
	},
	Authorize: func(ctx context.Context, tx pgx.Tx, userID string, op syncupload.Op, current map[string]any) *syncupload.Result {
		listID, ok := op.Data["list_id"].(string)
		if !ok {
			return nil
		}
		var member bool
		err := tx.QueryRow(ctx,
			`SELECT EXISTS (SELECT 1 FROM members WHERE list_id = $1 AND user_id = $2)`, listID, userID).Scan(&member)
		if err != nil || !member {
			return &syncupload.Result{Status: syncupload.Rejected, Code: "forbidden", Message: "not a member of the list"}
		}
		return nil
	},
}

// testRegistry returns the registry of the test app with notes and items.
func testRegistry() syncupload.Registry {
	return syncupload.Registry{Tables: map[string]syncupload.Table{
		"notes": {
			Name:    "notes",
			Columns: syncupload.ColumnsOf(noteRow{}),
			Mode:    syncupload.ReadWrite,
			Scope:   syncupload.OwnerScope("user_id"),
		},
		"items": {
			Name:    "items",
			Columns: syncupload.ColumnsOf(itemRow{}),
			Mode:    syncupload.ReadWrite,
			Scope:   memberScope,
		},
	}}
}

func startPostgres(t *testing.T) *pgxpool.Pool {
	t.Helper()
	return pgtest.StartPostgres(t, pgtest.Options{Migrate: migrate})
}

func seedUser(t *testing.T, pool *pgxpool.Pool, email string) string {
	t.Helper()
	var id string
	err := pool.QueryRow(context.Background(),
		`INSERT INTO users (email) VALUES ($1) RETURNING id::text`, email).Scan(&id)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func addMember(t *testing.T, pool *pgxpool.Pool, listID, userID string) {
	t.Helper()
	if _, err := pool.Exec(context.Background(),
		`INSERT INTO members (list_id, user_id) VALUES ($1, $2)`, listID, userID); err != nil {
		t.Fatal(err)
	}
}

func newID(t *testing.T, pool *pgxpool.Pool) string {
	t.Helper()
	var id string
	if err := pool.QueryRow(context.Background(), `SELECT gen_random_uuid()::text`).Scan(&id); err != nil {
		t.Fatal(err)
	}
	return id
}

// data decodes a JSON object with UseNumber, as the upload handler does.
func data(t *testing.T, format string, args ...any) map[string]any {
	t.Helper()
	dec := json.NewDecoder(bytes.NewReader(fmt.Appendf(nil, format, args...)))
	dec.UseNumber()
	var d map[string]any
	if err := dec.Decode(&d); err != nil {
		t.Fatalf("decode %s: %v", format, err)
	}
	return d
}

// apply runs one op in its own transaction and commits it.
func apply(t *testing.T, pool *pgxpool.Pool, reg syncupload.Registry, userID string, op syncupload.Op) syncupload.Result {
	t.Helper()
	ctx := context.Background()
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	res, err := syncupload.ApplyOp(ctx, tx, reg, userID, op)
	if err != nil {
		t.Fatalf("ApplyOp(%s %s %s): %v", op.Op, op.Table, op.ID, err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	return res
}

func put(table, id string, d map[string]any) syncupload.Op {
	return syncupload.Op{Op: "PUT", Table: table, ID: id, Data: d}
}

func patch(table, id string, d map[string]any) syncupload.Op {
	return syncupload.Op{Op: "PATCH", Table: table, ID: id, Data: d}
}

func del(table, id string) syncupload.Op {
	return syncupload.Op{Op: "DELETE", Table: table, ID: id}
}

func wantStatus(t *testing.T, res syncupload.Result, status syncupload.Status, code string) {
	t.Helper()
	if res.Status != status || res.Code != code {
		t.Fatalf("result = %+v, want status %v code %q", res, status, code)
	}
}

func rowCount(t *testing.T, pool *pgxpool.Pool, sql string, args ...any) int {
	t.Helper()
	var n int
	if err := pool.QueryRow(context.Background(), sql, args...).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}
