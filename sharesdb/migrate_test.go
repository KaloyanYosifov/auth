package sharesdb_test

import (
	"context"
	"testing"

	"github.com/KaloyanYosifov/go-shares/pgtest"
	"github.com/KaloyanYosifov/go-shares/sharesdb"
)

func TestMigrateCreatesTables(t *testing.T) {
	pool := pgtest.StartPostgres(t, pgtest.Options{Migrate: sharesdb.Migrate})
	ctx := context.Background()

	for _, table := range []string{"users", "invites", "recovery_codes", "refresh_tokens", "deleted_records"} {
		var exists bool
		err := pool.QueryRow(ctx,
			"SELECT EXISTS (SELECT 1 FROM information_schema.tables WHERE table_schema = 'public' AND table_name = $1)",
			table).Scan(&exists)
		if err != nil {
			t.Fatalf("check table %s: %v", table, err)
		}
		if !exists {
			t.Errorf("table %s does not exist", table)
		}
	}

	var metaType string
	err := pool.QueryRow(ctx,
		"SELECT data_type FROM information_schema.columns WHERE table_name = 'invites' AND column_name = 'meta'").
		Scan(&metaType)
	if err != nil {
		t.Fatalf("read invites.meta: %v", err)
	}
	if metaType != "jsonb" {
		t.Errorf("invites.meta type = %q, want jsonb", metaType)
	}

	var currency int
	err = pool.QueryRow(ctx,
		"SELECT count(*) FROM information_schema.columns WHERE table_name = 'invites' AND column_name = 'currency_code'").
		Scan(&currency)
	if err != nil {
		t.Fatalf("read invites.currency_code: %v", err)
	}
	if currency != 0 {
		t.Errorf("invites has a currency_code column")
	}
}

func TestMigrateTwiceIsNoop(t *testing.T) {
	pool := pgtest.StartPostgres(t, pgtest.Options{Migrate: sharesdb.Migrate})
	if err := sharesdb.Migrate(context.Background(), pool); err != nil {
		t.Fatalf("second migrate: %v", err)
	}
}
