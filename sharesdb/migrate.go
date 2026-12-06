// Package sharesdb owns the migrations of the tables that go-shares uses:
// users, invites, recovery_codes, refresh_tokens and deleted_records.
package sharesdb

import (
	"context"
	"embed"
	"fmt"
	"io/fs"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"
)

// TableName is the goose version table of the go-shares migrations. It is
// separate from the goose table of the app, so both sets of migrations can run
// on one database.
const TableName = "go_shares_db_version"

//go:embed migrations/*.sql
var migrationFiles embed.FS

// Migrate applies all pending go-shares migrations to the database of pool.
// Do not call it on a database whose app migrations already created these
// tables: the CREATE TABLE statements fail. The first migration creates the
// citext extension, which can need extra privileges on a managed PostgreSQL.
func Migrate(ctx context.Context, pool *pgxpool.Pool) error {
	conn := stdlib.OpenDBFromPool(pool)
	defer conn.Close()

	migrations, err := fs.Sub(migrationFiles, "migrations")
	if err != nil {
		return err
	}
	provider, err := goose.NewProvider(goose.DialectPostgres, conn, migrations, goose.WithTableName(TableName))
	if err != nil {
		return fmt.Errorf("create migration provider: %w", err)
	}
	if _, err := provider.Up(ctx); err != nil {
		return fmt.Errorf("apply migrations: %w", err)
	}
	return nil
}
