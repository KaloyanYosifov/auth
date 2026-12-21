// Package pgtest has helpers for integration tests against PostgreSQL.
package pgtest

import (
	"context"
	"fmt"
	"net/url"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/moby/moby/api/types/container"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/modules/postgres"
)

// templateDB is the migrated database that each test database copies.
const templateDB = "template_app"

// Options configures the shared test database.
type Options struct {
	// Migrate runs once on the template database, before the first test database is copied.
	Migrate func(ctx context.Context, pool *pgxpool.Pool) error
}

var (
	serverOnce sync.Once
	serverURL  *url.URL
	serverPool *pgxpool.Pool
	serverErr  error

	// createMu serializes CREATE DATABASE, because concurrent copies of one template can fail.
	createMu sync.Mutex
	dbCount  atomic.Int64
)

// StartPostgres returns a pool to a new database with the migrations of
// opts.Migrate and the powersync_repl role. All tests of a package share one
// postgres:17 container with logical replication, so a full run does not start
// a container per test. The template database is migrated only once, so all
// tests in one test binary share the opts.Migrate of the first call; the
// Migrate of later calls is ignored.
// The pool closes and the database is dropped when the test ends.
func StartPostgres(t testing.TB, opts Options) *pgxpool.Pool {
	t.Helper()
	ctx := context.Background()

	serverOnce.Do(func() { serverErr = startServer(ctx, opts) })
	if serverErr != nil {
		t.Fatalf("start postgres: %v", serverErr)
	}

	name := fmt.Sprintf("test_%d", dbCount.Add(1))
	createMu.Lock()
	_, err := serverPool.Exec(ctx, fmt.Sprintf("CREATE DATABASE %s TEMPLATE %s", name, templateDB))
	createMu.Unlock()
	if err != nil {
		t.Fatalf("create database %s: %v", name, err)
	}

	dbURL := *serverURL
	dbURL.Path = "/" + name
	pool, err := open(ctx, dbURL.String())
	if err != nil {
		t.Fatalf("open pool: %v", err)
	}
	t.Cleanup(func() {
		pool.Close()
		if _, err := serverPool.Exec(context.Background(), fmt.Sprintf("DROP DATABASE %s WITH (FORCE)", name)); err != nil {
			t.Errorf("drop database %s: %v", name, err)
		}
	})
	return pool
}

// startServer starts the shared container and migrates the template database.
// The testcontainers reaper removes the container when the test binary exits.
func startServer(ctx context.Context, opts Options) error {
	// The test binaries of all packages start at the same time and share one reaper container.
	// A binary can see that reaper before it runs and fail, so a failed start is tried again.
	var ctr *postgres.PostgresContainer
	var err error
	for attempt := 1; attempt <= 3; attempt++ {
		ctr, err = postgres.Run(ctx, "postgres:17",
			postgres.WithDatabase(templateDB),
			postgres.WithUsername("postgres"),
			postgres.WithPassword("postgres"),
			postgres.BasicWaitStrategies(),
			testcontainers.WithCmdArgs("-c", "wal_level=logical"),
			// A tmpfs at the image VOLUME path stops Docker from making an anonymous volume.
			testcontainers.WithTmpfs(map[string]string{"/var/lib/postgresql/data": "rw"}),
			// Docker removes the container when it stops for any reason, also when the reaper is gone.
			testcontainers.WithHostConfigModifier(func(hc *container.HostConfig) { hc.AutoRemove = true }),
		)
		if err == nil {
			break
		}
		_ = testcontainers.TerminateContainer(ctr)
		time.Sleep(time.Duration(attempt) * 2 * time.Second)
	}
	if err != nil {
		return err
	}
	raw, err := ctr.ConnectionString(ctx, "sslmode=disable")
	if err != nil {
		return fmt.Errorf("connection string: %w", err)
	}
	serverURL, err = url.Parse(raw)
	if err != nil {
		return fmt.Errorf("parse connection string: %w", err)
	}

	// The admin pool uses the postgres database, because a template must have no connections.
	adminURL := *serverURL
	adminURL.Path = "/postgres"
	serverPool, err = open(ctx, adminURL.String())
	if err != nil {
		return fmt.Errorf("open admin pool: %w", err)
	}
	// The migrations grant to powersync_repl, so the role must exist first.
	if _, err := serverPool.Exec(ctx, "CREATE ROLE powersync_repl LOGIN REPLICATION"); err != nil {
		return fmt.Errorf("create powersync_repl: %w", err)
	}
	if opts.Migrate != nil {
		templatePool, err := open(ctx, raw)
		if err != nil {
			return fmt.Errorf("open template pool: %w", err)
		}
		// The template pool closes before the first copy, because a template must have no connections.
		err = opts.Migrate(ctx, templatePool)
		templatePool.Close()
		if err != nil {
			return fmt.Errorf("migrate: %w", err)
		}
	}
	return nil
}

// open creates a pgx pool for url and checks that the database answers.
func open(ctx context.Context, url string) (*pgxpool.Pool, error) {
	pool, err := pgxpool.New(ctx, url)
	if err != nil {
		return nil, fmt.Errorf("create pool: %w", err)
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("ping database: %w", err)
	}
	return pool, nil
}
