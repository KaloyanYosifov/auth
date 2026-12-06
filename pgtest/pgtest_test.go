package pgtest_test

import (
	"context"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/KaloyanYosifov/go-shares/pgtest"
)

func migrateProbe(ctx context.Context, pool *pgxpool.Pool) error {
	_, err := pool.Exec(ctx, "CREATE TABLE probe (id int)")
	return err
}

func insertAndCount(t *testing.T, pool *pgxpool.Pool) int {
	t.Helper()
	ctx := context.Background()
	if _, err := pool.Exec(ctx, "INSERT INTO probe (id) VALUES (1)"); err != nil {
		t.Fatalf("insert: %v", err)
	}
	var n int
	if err := pool.QueryRow(ctx, "SELECT count(*) FROM probe").Scan(&n); err != nil {
		t.Fatalf("count: %v", err)
	}
	return n
}

func TestStartPostgresRunsMigrate(t *testing.T) {
	pool := pgtest.StartPostgres(t, pgtest.Options{Migrate: migrateProbe})
	if n := insertAndCount(t, pool); n != 1 {
		t.Fatalf("count = %d, want 1", n)
	}
}

func TestEachTestGetsOwnDatabase(t *testing.T) {
	for _, name := range []string{"first", "second"} {
		t.Run(name, func(t *testing.T) {
			pool := pgtest.StartPostgres(t, pgtest.Options{Migrate: migrateProbe})
			if n := insertAndCount(t, pool); n != 1 {
				t.Fatalf("count = %d, want 1", n)
			}
		})
	}
}
