# auth

This repo has the auth-server and the shared Go packages of money-tracker, todo-grande and my-player.

Module path: `github.com/KaloyanYosifov/auth`.

## Packages

| Package | What it does |
|---|---|
| `authverify` | Checks the access tokens of auth-server in an app. It gets the public keys from the JWKS URL and holds no private key. `RequireUser` puts the user ID and the email in the request context. |
| `authverify/authverifytest` | A test issuer for app tests: a JWKS server and signed tokens. |
| `syncdb` | Owns the migration of the `deleted_records` table that the apps use for sync. |
| `syncupload` | Applies PowerSync upload batches through a registry of tables, scopes, rules and a validator. It reads the user with `authverify.UserID`. |
| `ratelimit` | A per-IP rate limiter (`IPLimiter`, `NewIPLimiter`) and the key function `Key`, which puts IPv6 addresses of one /64 in one bucket. |
| `secretbox` | Seals and opens secrets with AES-256-GCM, bound to a user ID. |
| `httpx` | Gets the client IP of a request behind trusted proxies. |
| `pgtest` | Starts one PostgreSQL 17 container for each test binary and gives each test its own database from a template. |

## auth-server

`cmd/auth-server` is the OIDC provider on `https://auth.kyosifov.com`. The image is `kyosifov/auth-server:<tag>`. A `v*` tag pushes it.

```sh
auth-server [serve]   # the default
auth-server migrate   # runs the auth-db migrations and exits; needs only DATABASE_URL
auth-server admin <command> [flags]
```

`serve` also runs the migrations before it starts.

### Endpoints

| Path | Use |
|---|---|
| `/.well-known/openid-configuration` | Discovery |
| `/authorize` | Authorization (code flow; PKCE with S256 for public clients) |
| `/oauth/token` | Token |
| `/oauth/introspect` | Introspection |
| `/userinfo` | Userinfo |
| `/revoke` | Token revocation (not `/oauth/revoke`) |
| `/end_session` | Logout |
| `/keys` | JWKS |
| `/login`, `/login/totp`, `/login/recovery` | Login pages |
| `/invite`, `/invite/confirm` | Invite pages |
| `/healthz` | Health check |

The apps request the scopes `openid email offline_access`. Without `offline_access`, there is no refresh token. The access token is an EdDSA JWT that is valid for 10 minutes. Its `sub` is the user UUID, and it has the extra claim `email`.

### Environment

| Variable | Meaning |
|---|---|
| `AUTH_ISSUER` | Issuer URL. Must be `https://`, except for a localhost URL |
| `DATABASE_URL` | auth-db DSN |
| `LISTEN_ADDR` | Default `:8080` |
| `METRICS_ADDR` | Address of the `/metrics` listener. Default `:9090`. `/metrics` is not on `LISTEN_ADDR` |
| `AUTH_SIGNING_KEYS` | One or more PKCS#8 Ed25519 PEM blocks, one after the other. Same PEM format as `JWT_PRIVATE_KEY_PEM` in money-tracker |
| `AUTH_SIGNING_KEY_ACTIVE` | The kid of the key that signs. The kid is the first 16 characters of the base64url SHA-256 of the public key |
| `AUTH_CLIENTS_FILE` | Path of the YAML client file |
| `AUTH_CRYPTO_KEY` | 32 bytes, base64. `op.Config.CryptoKey`, which `op` uses to encrypt its codes |
| `TOTP_ENC_KEY` | 32 bytes, base64. The same key money-tracker uses, so the imported TOTP secrets open |
| `DISABLE_TOTP` | `true` skips the TOTP step. Allowed only when `AUTH_ISSUER` is a localhost URL |
| `TRUSTED_PROXY_CIDRS` | Comma list for `httpx.ClientIP` |
| `COOKIE_SECURE` | Default `true` |
| `MY_PLAYER_CLIENT_SECRET` | The client secret of `my-player`. The client file names this variable in `secret_env` |

To rotate the signing key, add the new PEM block to `AUTH_SIGNING_KEYS` and keep the old one. Change `AUTH_SIGNING_KEY_ACTIVE` to the new kid. Remove the old block when the tokens that it signed have expired.

### Client file

The file at `AUTH_CLIENTS_FILE`. Redirect URIs and post-logout redirect URIs must match exactly. This is the production file:

```yaml
clients:
  - id: money-tracker
    type: public                        # public | confidential
    redirect_uris:
      - https://money.kyosifov.com/auth/callback
      - moneytracker://auth/callback
      - http://127.0.0.1:18765/callback
    post_logout_redirect_uris:
      - https://money.kyosifov.com/login
      - moneytracker://login
    audience: [mt-api, mt-powersync]
    refresh: true                       # adds the refresh_token grant
  - id: todo-grande
    type: public
    redirect_uris:
      - https://todo.kyosifov.com/auth/callback
      - todogrande://auth/callback
    post_logout_redirect_uris:
      - https://todo.kyosifov.com/
      - todogrande://logout
    audience: [tg-api, tg-powersync]
    refresh: true
  - id: my-player
    type: confidential
    secret_env: MY_PLAYER_CLIENT_SECRET # name of the env var that holds the secret
    redirect_uris:
      - https://my-player.kyosifov.com/api/oidc/callback
    post_logout_redirect_uris:
      - https://my-player.kyosifov.com/
      - myplayer://logout
    audience: []
    refresh: false
```

A `public` client uses PKCE and has no secret. A `confidential` client sends its secret with HTTP Basic auth and must have `secret_env`. A redirect URI with `http://` is allowed only for localhost.

### CORS

The allowed origins are the scheme, host and port of each `http` or `https` redirect URI of a `public` client. Custom schemes give no origin. With the file above, the allowed origins are `https://money.kyosifov.com` and `https://todo.kyosifov.com`. CORS applies to the OIDC routes (`/oauth/token`, `/revoke`, `/end_session`, `/keys` and the others). The login and invite pages get no CORS headers. CORS responses never set `Access-Control-Allow-Credentials`.

The web apps must open `/end_session` as a top-level navigation, not with `fetch`, because the `auth_session` cookie (`SameSite=Lax`) goes only with a navigation.

### Admin commands

The admin commands need `DATABASE_URL` and `AUTH_ISSUER`. `reset-totp`, `import-money-tracker` and `create-user` with `--totp-secret` also need `TOTP_ENC_KEY`.

| Command | What it does |
|---|---|
| `admin invite --email <e>` | Creates an invite and prints the invite link |
| `admin reset-totp --email <e>` | Resets the TOTP of the user, revokes all auth sessions of the user and prints a new invite link |
| `admin revoke-sessions --email <e>` | Revokes all auth sessions and refresh tokens of the user and prints the count |
| `admin disable-user --email <e>` | Disables the user. The user cannot log in, exchange a code or refresh, and all sessions and refresh tokens end. An access token that exists stays valid until it expires (at most 10 minutes). The data in the apps stays |
| `admin enable-user --email <e>` | Enables a disabled user again. The user can log in again |
| `admin import-money-tracker --from-dsn <dsn>` | Copies `users` and `recovery_codes` from the money-tracker database. A second run copies nothing. It stops if a user with the same email and another ID exists |
| `admin create-user --email <e> --password <p> [--totp-secret <base32>]` | Creates an active user and prints its ID |

`admin create-user` works only when `AUTH_ISSUER` is a localhost URL. It is for test stacks. Do not use it in production.

`admin reset-totp` refuses a disabled user. Run `admin enable-user` first.

### Forgotten password

Run `admin reset-totp --email <email>` and send the printed link to the user. The link is valid for 24 hours. On that page, the user sets a new password and a new TOTP. All sessions of the user end.

### Sessions page

`https://auth.kyosifov.com/account` lists the sessions of the logged-in user. The user can end one session or all other sessions. The page shows sessions only. Password and TOTP changes stay with the admin commands.

### Metrics

`/metrics` is on `METRICS_ADDR`, in the Prometheus text format. The metrics are:

| Metric | Labels | Meaning |
|---|---|---|
| `auth_logins_total` | `result` | Login attempts on the auth host: `ok`, `bad_credentials`, `locked`, `bad_code`, `disabled`, `setup_incomplete` |
| `auth_token_grants_total` | `grant`, `result` | Token requests. `grant` is `authorization_code` or `refresh_token`. `result` is `ok`, `invalid_grant` or `error` |
| `auth_refresh_reuse_total` | | Refresh tokens used again after rotation |
| `auth_cleanup_runs_total` | `result` | Cleanup passes: `ok` or `error` |
| `auth_cleanup_deleted_total` | `table` | Rows that the cleanup deleted, by table |
| `auth_cleanup_last_success_timestamp_seconds` | | Unix time of the last cleanup pass without an error (gauge) |

## syncdb migrations

`syncdb.Migrate` creates the `deleted_records` table. It records its version in its own goose table, `sync_db_version`. An app that already has `deleted_records` from its own migrations (for example money-tracker) must not call it, because `CREATE TABLE` fails with "relation already exists".

## Request body limits

The login and invite forms read at most 64 KiB per request. The sync upload handler reads at most `HandlerConfig.MaxBodyBytes` (default 1 MiB) and answers 413 `too_large` for a larger body.

## Use a local copy

To test a consumer against a local copy of this repo, run this in the consumer's Go module folder:

```sh
go work init . ../auth
```

Add `go.work` and `go.work.sum` to the consumer's `.gitignore`. Do not commit them.

## Development

```sh
make vet test
```

The tests that use PostgreSQL need Docker. Run the tests through `make test`. It sets `TESTCONTAINERS_DOCKER_SOCKET_OVERRIDE`, so the testcontainers reaper removes the containers after the run. Do not set `TESTCONTAINERS_RYUK_DISABLED`, because then the containers stay.
