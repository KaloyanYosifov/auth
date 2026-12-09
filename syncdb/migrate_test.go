package syncdb_test

import (
	"context"
	"slices"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/KaloyanYosifov/auth/pgtest"
	"github.com/KaloyanYosifov/auth/syncdb"
)

func tableExists(t *testing.T, pool *pgxpool.Pool, table string) bool {
	t.Helper()
	var exists bool
	err := pool.QueryRow(context.Background(),
		"SELECT EXISTS (SELECT 1 FROM information_schema.tables WHERE table_schema = 'public' AND table_name = $1)",
		table).Scan(&exists)
	if err != nil {
		t.Fatalf("check table %s: %v", table, err)
	}
	return exists
}

func queryStrings(t *testing.T, pool *pgxpool.Pool, sql string, args ...any) []string {
	t.Helper()
	rows, err := pool.Query(context.Background(), sql, args...)
	if err != nil {
		t.Fatalf("query: %v", err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			t.Fatalf("scan: %v", err)
		}
		out = append(out, s)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("rows: %v", err)
	}
	return out
}

func TestMigrateCreatesDeletedRecords(t *testing.T) {
	pool := pgtest.StartPostgres(t, pgtest.Options{Migrate: syncdb.Migrate})

	if !tableExists(t, pool, "deleted_records") {
		t.Fatal("table deleted_records does not exist")
	}
	if !tableExists(t, pool, "sync_db_version") {
		t.Error("table sync_db_version does not exist")
	}
	if tableExists(t, pool, "users") {
		t.Error("table users exists")
	}

	columns := queryStrings(t, pool,
		"SELECT column_name FROM information_schema.columns WHERE table_schema = 'public' AND table_name = 'deleted_records' ORDER BY ordinal_position")
	if want := []string{"table_name", "id", "user_id", "deleted_at"}; !slices.Equal(columns, want) {
		t.Errorf("columns = %v, want %v", columns, want)
	}

	pk := queryStrings(t, pool, `
		SELECT k.column_name
		FROM information_schema.table_constraints c
		JOIN information_schema.key_column_usage k
		  ON k.constraint_name = c.constraint_name AND k.table_schema = c.table_schema
		WHERE c.table_schema = 'public' AND c.table_name = 'deleted_records' AND c.constraint_type = 'PRIMARY KEY'
		ORDER BY k.ordinal_position`)
	if want := []string{"table_name", "id"}; !slices.Equal(pk, want) {
		t.Errorf("primary key = %v, want %v", pk, want)
	}
}

func TestMigrateTwice(t *testing.T) {
	pool := pgtest.StartPostgres(t, pgtest.Options{Migrate: syncdb.Migrate})
	if err := syncdb.Migrate(context.Background(), pool); err != nil {
		t.Fatalf("second migrate: %v", err)
	}
}
