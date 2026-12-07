# go-shares

Shared Go code for money-tracker and todo-grande: auth, user invites, PowerSync upload and secret sealing.

Module path: `github.com/KaloyanYosifov/go-shares`.

## Packages

| Package | What it does |
|---|---|
| `secretbox` | Seals and opens secrets with AES-256-GCM, bound to a user ID. |
| `httpx` | Gets the client IP of a request behind trusted proxies. |
| `pgtest` | Starts one PostgreSQL 17 container for each test binary and gives each test its own database from a template. |
| `sharesdb` | Owns the migrations of the shared tables (`users`, `invites`, `recovery_codes`, `refresh_tokens`, `deleted_records`). |
| `auth` | Passwords, TOTP, recovery codes, JWTs, refresh tokens, rate limits, middleware and the auth HTTP handlers. App names and audiences come from `auth.Config`. |
| `users` | Invites with generic meta, and TOTP reset. |
| `syncupload` | Applies PowerSync upload batches through a registry of tables, scopes, rules and a validator. |

## sharesdb migrations

`sharesdb.Migrate` creates the shared tables. It records its versions in its own goose table, `go_shares_db_version`. Use it only on a database that does not have these tables yet. An app that already created them with its own migrations (for example money-tracker) must not call it, because `CREATE TABLE` fails with "relation already exists". Such an app keeps its own migrations and makes sure that its tables have the same columns.

The first migration runs `CREATE EXTENSION citext`. On a managed PostgreSQL, the database user can need extra privileges for this, or an admin must create the extension first.

## Request body limits

The auth handlers read at most 64 KiB of JSON per request. The sync upload handler reads at most `HandlerConfig.MaxBodyBytes` (default 1 MiB) and answers 413 `too_large` for a larger body.

## Use a local copy

To test a consumer against a local copy of go-shares, run this in the consumer's Go module folder:

```sh
go work init . ../go-shares
```

Add `go.work` and `go.work.sum` to the consumer's `.gitignore`. Do not commit them.

## Development

```sh
make vet test
```

The tests that use PostgreSQL need Docker. Run the tests through `make test`. It sets `TESTCONTAINERS_DOCKER_SOCKET_OVERRIDE`, so the testcontainers reaper removes the containers after the run. Do not set `TESTCONTAINERS_RYUK_DISABLED`, because then the containers stay.
