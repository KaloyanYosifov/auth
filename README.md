# go-shares

Shared Go code for money-tracker and todo-grande: auth, user invites, PowerSync upload and secret sealing.

Module path: `github.com/KaloyanYosifov/go-shares`. The repo is private, so set `GOPRIVATE=github.com/KaloyanYosifov/*` in each consumer.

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

The tests that use PostgreSQL need Docker.
