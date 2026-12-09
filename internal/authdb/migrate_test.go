package authdb_test

import (
	"context"
	"testing"

	"github.com/KaloyanYosifov/auth/internal/authdb"
	"github.com/KaloyanYosifov/auth/pgtest"
)

func TestMigrateCreatesTables(t *testing.T) {
	pool := pgtest.StartPostgres(t, pgtest.Options{Migrate: authdb.Migrate})
	ctx := context.Background()

	exists := func(table string) bool {
		t.Helper()
		var ok bool
		err := pool.QueryRow(ctx,
			"SELECT EXISTS (SELECT 1 FROM information_schema.tables WHERE table_schema = 'public' AND table_name = $1)",
			table).Scan(&ok)
		if err != nil {
			t.Fatalf("check table %s: %v", table, err)
		}
		return ok
	}

	for _, table := range []string{"users", "invites", "recovery_codes", "refresh_tokens", "auth_sessions", "auth_requests", "auth_db_version"} {
		if !exists(table) {
			t.Errorf("table %s does not exist", table)
		}
	}
	if exists("deleted_records") {
		t.Error("table deleted_records exists")
	}

	var meta int
	err := pool.QueryRow(ctx,
		"SELECT count(*) FROM information_schema.columns WHERE table_name = 'invites' AND column_name = 'meta'").
		Scan(&meta)
	if err != nil {
		t.Fatalf("read invites.meta: %v", err)
	}
	if meta != 0 {
		t.Error("invites has a meta column")
	}
}

func TestMigrateTwiceIsNoop(t *testing.T) {
	pool := pgtest.StartPostgres(t, pgtest.Options{Migrate: authdb.Migrate})
	if err := authdb.Migrate(context.Background(), pool); err != nil {
		t.Fatalf("second migrate: %v", err)
	}
}
