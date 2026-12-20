// Package syncdb owns the migrations of the sync tables that apps use:
// deleted_records.
package syncdb

import (
	"context"
	"embed"
	"fmt"
	"io/fs"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"
)

// TableName is the goose version table of the sync migrations. It is
// separate from the goose table of the app, so both sets of migrations can run
// on one database.
const TableName = "sync_db_version"

//go:embed migrations/*.sql
var migrationFiles embed.FS

// Migrate applies all pending sync migrations to the database of pool.
// Do not call it on a database whose app migrations already created
// deleted_records: the CREATE TABLE statement fails.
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
