// Command auth-server is the OIDC provider of the apps.
//
//	auth-server [serve]
//	auth-server migrate
//	auth-server admin <command> [flags]
package main

import (
	"context"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/KaloyanYosifov/auth/internal/admin"
	"github.com/KaloyanYosifov/auth/internal/authdb"
	"github.com/KaloyanYosifov/auth/internal/cleanup"
	"github.com/KaloyanYosifov/auth/internal/config"
	"github.com/KaloyanYosifov/auth/internal/server"
)

const usage = `usage:
  auth-server [serve]
  auth-server migrate
  auth-server admin invite --email <e>
  auth-server admin reset-totp --email <e>
  auth-server admin revoke-sessions --email <e>
  auth-server admin disable-user --email <e>
  auth-server admin enable-user --email <e>
  auth-server admin import-money-tracker --from-dsn <dsn>
  auth-server admin create-user --email <e> --password <p> [--totp-secret <base32>]
`

// errUsage makes the process print the usage and exit with code 2.
var errUsage = errors.New("usage")

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	err := run(ctx, os.Args[1:], logger)
	stop()

	switch {
	case errors.Is(err, errUsage):
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	case err != nil:
		logger.Error("auth-server failed", "error", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string, logger *slog.Logger) error {
	cmd := "serve"
	if len(args) > 0 {
		cmd, args = args[0], args[1:]
	}
	switch cmd {
	case "serve":
		return serve(ctx, logger)
	case "migrate":
		return migrate(ctx)
	case "admin":
		return runAdmin(ctx, args, os.Stdout)
	default:
		return errUsage
	}
}

func serve(ctx context.Context, logger *slog.Logger) error {
	cfg, err := config.Load(os.Getenv)
	if err != nil {
		return err
	}
	pool, err := openPool(ctx, cfg.DatabaseURL)
	if err != nil {
		return err
	}
	defer pool.Close()
	if err := authdb.Migrate(ctx, pool); err != nil {
		return err
	}
	go cleanup.Loop(ctx, pool, logger, time.Hour)
	srv, err := server.New(cfg, pool, logger)
	if err != nil {
		return err
	}

	metricsSrv := server.NewMetrics(cfg.MetricsAddr)

	servers := []*http.Server{srv, metricsSrv}
	errc := make(chan error, len(servers))
	go func() {
		logger.Info("auth-server listening", "addr", cfg.ListenAddr, "issuer", cfg.Issuer)
		errc <- srv.ListenAndServe()
	}()
	go func() {
		logger.Info("metrics listening", "addr", cfg.MetricsAddr)
		errc <- metricsSrv.ListenAndServe()
	}()

	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
	}
	logger.Info("auth-server shutting down")
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	var errs []error
	for _, s := range servers {
		errs = append(errs, s.Shutdown(shutdownCtx))
	}
	for range servers {
		if err := <-errc; !errors.Is(err, http.ErrServerClosed) {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func migrate(ctx context.Context) error {
	dsn, err := requireEnv("DATABASE_URL")
	if err != nil {
		return err
	}
	pool, err := openPool(ctx, dsn)
	if err != nil {
		return err
	}
	defer pool.Close()
	return authdb.Migrate(ctx, pool)
}

func runAdmin(ctx context.Context, args []string, out io.Writer) error {
	if len(args) == 0 {
		return errUsage
	}
	name, args := args[0], args[1:]

	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	email := fs.String("email", "", "")
	password := fs.String("password", "", "")
	totpSecret := fs.String("totp-secret", "", "")
	fromDSN := fs.String("from-dsn", "", "")
	if err := fs.Parse(args); err != nil || fs.NArg() > 0 {
		return errUsage
	}

	var needed []string
	needTOTPKey := false
	switch name {
	case "invite", "reset-totp", "revoke-sessions", "disable-user", "enable-user":
		needed = []string{*email}
		needTOTPKey = name == "reset-totp"
	case "import-money-tracker":
		needed = []string{*fromDSN}
		needTOTPKey = true
	case "create-user":
		needed = []string{*email, *password}
		needTOTPKey = *totpSecret != ""
	default:
		return errUsage
	}
	for _, v := range needed {
		if strings.TrimSpace(v) == "" {
			return errUsage
		}
	}

	dsn, dsnErr := requireEnv("DATABASE_URL")
	issuer, issuerErr := requireEnv("AUTH_ISSUER")
	var totpKey []byte
	var keyErr error
	if needTOTPKey {
		totpKey, keyErr = totpEncKey()
	}
	if err := errors.Join(dsnErr, issuerErr, keyErr); err != nil {
		return err
	}

	pool, err := openPool(ctx, dsn)
	if err != nil {
		return err
	}
	defer pool.Close()
	a := admin.New(pool, out, issuer, totpKey)

	switch name {
	case "invite":
		return a.Invite(ctx, *email)
	case "reset-totp":
		return a.ResetTOTP(ctx, *email)
	case "revoke-sessions":
		return a.RevokeSessions(ctx, *email)
	case "disable-user":
		return a.DisableUser(ctx, *email)
	case "enable-user":
		return a.EnableUser(ctx, *email)
	case "import-money-tracker":
		return a.ImportMoneyTracker(ctx, *fromDSN)
	default:
		return a.CreateUser(ctx, *email, *password, *totpSecret)
	}
}

func openPool(ctx context.Context, dsn string) (*pgxpool.Pool, error) {
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		return nil, fmt.Errorf("open database: %w", err)
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("connect to database: %w", err)
	}
	return pool, nil
}

func requireEnv(name string) (string, error) {
	v := strings.TrimSpace(os.Getenv(name))
	if v == "" {
		return "", fmt.Errorf("%s is required", name)
	}
	return v, nil
}

func totpEncKey() ([]byte, error) {
	v, err := requireEnv("TOTP_ENC_KEY")
	if err != nil {
		return nil, err
	}
	key, err := base64.StdEncoding.DecodeString(v)
	if err != nil {
		return nil, fmt.Errorf("TOTP_ENC_KEY: not valid base64: %w", err)
	}
	if len(key) != 32 {
		return nil, fmt.Errorf("TOTP_ENC_KEY: must decode to 32 bytes, got %d", len(key))
	}
	return key, nil
}
