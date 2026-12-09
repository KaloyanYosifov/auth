// Package authdb owns the migrations of the auth-server database: users,
// invites, recovery_codes, auth_sessions, refresh_tokens and auth_requests.
package authdb

import (
	"context"
	"embed"
	"fmt"
	"io/fs"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"
)

// TableName is the goose version table of the auth-server migrations.
const TableName = "auth_db_version"

//go:embed migrations/*.sql
var migrationFiles embed.FS

// Migrate applies all pending auth-server migrations to the database of pool.
// The first migration creates the citext extension, which can need extra
// privileges on a managed PostgreSQL.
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
