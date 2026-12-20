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

func TestMigrateAccountAndDisable(t *testing.T) {
	pool := pgtest.StartPostgres(t, pgtest.Options{Migrate: authdb.Migrate})
	ctx := context.Background()

	tests := []struct {
		table, column, dataType, nullable string
		hasDefault                        bool
		columnDefault                     string
	}{
		{table: "users", column: "disabled_at", dataType: "timestamp with time zone", nullable: "YES"},
		{table: "auth_sessions", column: "user_agent", dataType: "text", nullable: "NO", hasDefault: true, columnDefault: "''::text"},
		{table: "auth_sessions", column: "started_at", dataType: "timestamp with time zone", nullable: "NO", hasDefault: true},
	}
	for _, tt := range tests {
		t.Run(tt.table+"."+tt.column, func(t *testing.T) {
			var dataType, nullable string
			var columnDefault *string
			err := pool.QueryRow(ctx,
				"SELECT data_type, is_nullable, column_default FROM information_schema.columns WHERE table_schema = 'public' AND table_name = $1 AND column_name = $2",
				tt.table, tt.column).Scan(&dataType, &nullable, &columnDefault)
			if err != nil {
				t.Fatalf("read %s.%s: %v", tt.table, tt.column, err)
			}
			if dataType != tt.dataType {
				t.Errorf("data_type = %q, want %q", dataType, tt.dataType)
			}
			if nullable != tt.nullable {
				t.Errorf("is_nullable = %q, want %q", nullable, tt.nullable)
			}
			if tt.hasDefault && columnDefault == nil {
				t.Error("column has no default")
			}
			if tt.columnDefault != "" && (columnDefault == nil || *columnDefault != tt.columnDefault) {
				t.Errorf("column_default = %v, want %q", columnDefault, tt.columnDefault)
			}
		})
	}
}
