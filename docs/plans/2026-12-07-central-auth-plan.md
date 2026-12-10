# Central auth server Implementation Plan

**Goal:** Change go-shares into the `auth` repo: a library for the apps (`authverify`, `syncdb`, `syncupload`, `ratelimit`, `secretbox`, `httpx`, `pgtest`) plus the `auth-server` binary, an OIDC provider on `https://auth.kyosifov.com` that money-tracker, todo-grande and my-player use for login.

**Architecture:** `cmd/auth-server` uses the `op` package of `github.com/zitadel/oidc/v3` for the OIDC protocol. A storage adapter connects `op` to PostgreSQL (its own CNPG database) and to the password, TOTP, recovery-code, refresh-token and lockout code that the `auth` and `users` packages have today. These packages move to `internal/`. The login, TOTP and invite pages are server-rendered HTML on the auth host. The apps check access tokens with the new `authverify` package, which fetches the JWKS and holds no private key.

**Tech Stack:** Go 1.26, `github.com/zitadel/oidc/v3` (`op` for the server, `rp` in tests), `github.com/go-jose/go-jose/v4` (comes with zitadel/oidc), golang-jwt v5, pgx v5, goose v3, pquerna/otp, `go.yaml.in/yaml/v3`, `html/template`, testcontainers-go with PostgreSQL 17.

---

## Open questions

1. The apps have a session list today (`GET /api/auth/sessions`, `DELETE /api/auth/sessions/{id}`). This plan removes it with the old handlers and has no replacement. Logout on the auth host ends all clients of one auth-host session, and `auth-server admin revoke-sessions` ends all sessions of a user. If you want a session list, add an account page on the auth host in a later plan.
2. The `role` column of `users` stays, so that the money-tracker import copies rows without change. No client gets the role in a token, because every user may use every client.

## Context

- The user renames the folder `go-shares` to `auth` and the GitHub repo `KaloyanYosifov/go-shares` to `KaloyanYosifov/auth`. This plan does not do the rename. It changes only the module path (Task 1). GitHub redirects the old repo URL, but Go uses the path in `go.mod`, so the apps must change their imports when they move to the new version.
- The other plans of this change depend on this one: money-tracker, todo-grande, my-player and home-infrastructure, each in `docs/plans/2026-12-07-central-auth-plan.md` of its repo. They use the names in "Contract for the other plans" below. Do not change these names.
- The apps pin a pseudo-version today. Tag `v0.2.0` after the last task, so the apps can pin a real version.
- Tests that use PostgreSQL need Docker. Run them through `make test`, which sets `TESTCONTAINERS_DOCKER_SOCKET_OVERRIDE`.
- Commit after each task.

## Contract for the other plans

The money-tracker, todo-grande, my-player and home-infrastructure plans use the names, variables and file format in this section exactly. Change them only together with those plans.

### Shared names

| Name | Value |
|---|---|
| Module path | `github.com/KaloyanYosifov/auth` |
| Binary | `cmd/auth-server` |
| Image | `kyosifov/auth-server:<tag>` (Docker Hub, same as `kyosifov/money-tracker-api` and `kyosifov/todo-grande-api`) |
| Issuer | `https://auth.kyosifov.com` |
| Discovery | `/.well-known/openid-configuration` |
| Endpoints (`op` defaults, checked in `pkg/op/op.go` of zitadel/oidc) | `/authorize`, `/oauth/token`, `/oauth/introspect`, `/userinfo`, `/revoke`, `/end_session`, `/keys` |
| Clients | `money-tracker` (public, PKCE, audience `mt-api`, `mt-powersync`), `todo-grande` (public, PKCE, audience `tg-api`, `tg-powersync`), `my-player` (confidential, client secret, redirect URI `https://my-player.kyosifov.com/api/oidc/callback`, scopes `openid email`, ID token with `email`, no API audience) |
| Scopes that apps request | `openid email offline_access`. `op` gives a refresh token only with `offline_access` |
| Access token | EdDSA JWT, 10 minutes, `sub` = user UUID, extra claim `email` |
| Library for apps | `authverify` (and `authverify/authverifytest` for app tests) |
| App sync table migrations | `syncdb.Migrate`, goose table `sync_db_version` |
| Rate limiter for apps | `ratelimit.IPLimiter`, `ratelimit.NewIPLimiter`, `ratelimit.Key` |

The endpoint for token revocation is `/revoke`, not `/oauth/revoke`. This is the `op` default (`defaultRevocationEndpoint = "revoke"`). The API audiences are the values that money-tracker (`api/internal/auth/config.go:13-14`) and todo-grande (`api/internal/httpserver/server.go:45-46`) use today, so the PowerSync audiences do not change.

### Environment variables of auth-server

| Variable | Meaning |
|---|---|
| `AUTH_ISSUER` | Issuer URL. Must be `https://`, except for a localhost URL |
| `DATABASE_URL` | auth-db DSN |
| `LISTEN_ADDR` | Default `:8080` |
| `AUTH_SIGNING_KEYS` | One or more PKCS#8 Ed25519 PEM blocks, one after the other. Same PEM format as `JWT_PRIVATE_KEY_PEM` in money-tracker |
| `AUTH_SIGNING_KEY_ACTIVE` | The kid of the key that signs. The kid is the first 16 characters of the base64url SHA-256 of the public key, as in `auth/tokens.go:36-38` today |
| `AUTH_CLIENTS_FILE` | Path of the YAML client file |
| `AUTH_CRYPTO_KEY` | 32 bytes, base64. `op.Config.CryptoKey`, which `op` uses to encrypt its codes |
| `TOTP_ENC_KEY` | 32 bytes, base64. The same key money-tracker uses today, so the imported TOTP secrets open |
| `DISABLE_TOTP` | `true` skips the TOTP step. Allowed only when `AUTH_ISSUER` is a localhost URL |
| `TRUSTED_PROXY_CIDRS` | Comma list for `httpx.ClientIP` |
| `COOKIE_SECURE` | Default `true` |
| `MY_PLAYER_CLIENT_SECRET` | The client secret of `my-player`. The client file names this variable in `secret_env` |

### Client file format

The file at `AUTH_CLIENTS_FILE`. Redirect URIs and post-logout redirect URIs match exactly. `http://127.0.0.1:18765/callback` is the loopback login of the money-tracker import script (RFC 8252). This is the production file:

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

`moneytracker` is the Expo scheme in `app/app.json:7` of money-tracker. The money-tracker redirect and post-logout URIs match the money-tracker plan. The my-player post-logout URIs match the my-player plan.

### CORS

The web builds of money-tracker and todo-grande call `/oauth/token`, `/revoke`, `/end_session` and `/keys` from their own origins. The allowed origins are the scheme, host and port of each `http` or `https` redirect URI of a `public` client. Custom schemes give no origin. With the file above, the allowed origins are `https://money.kyosifov.com` and `https://todo.kyosifov.com`. CORS responses never set `Access-Control-Allow-Credentials`.

The web apps open `/end_session` as a top-level navigation, not with `fetch`, because the `auth_session` cookie (`SameSite=Lax`) goes only with a navigation. CORS on `/end_session` covers only a `fetch` that does not need the cookie.

## File Structure

| File | Responsibility |
|---|---|
| `go.mod` | Module path `github.com/KaloyanYosifov/auth`, new dependency `github.com/zitadel/oidc/v3` |
| `ratelimit/ratelimit.go`, `ratelimit/ratelimit_test.go` | `IPLimiter` and `Key`, moved from `auth/ratelimit.go` |
| `syncdb/migrate.go`, `syncdb/migrations/00001_deleted_records.sql`, `syncdb/migrate_test.go` | The `deleted_records` table for apps |
| `authverify/verifier.go` | `Config`, `Verifier`, `New`, `RequireUser` |
| `authverify/jwks.go` | JWKS fetch, parse (OKP Ed25519) and cache |
| `authverify/context.go` | `UserID`, `Email` |
| `authverify/verifier_test.go` | Unit tests with an `httptest` JWKS server |
| `authverify/authverifytest/issuer.go` | Test issuer for app tests: JWKS server and signed tokens |
| `syncupload/handler.go`, `syncupload/handler_test.go`, `syncupload/testdata_test.go` | Read the user from `authverify.UserID` |
| `internal/authdb/migrate.go`, `internal/authdb/migrations/00001_auth.sql`, `internal/authdb/migrations/00002_oidc.sql`, `internal/authdb/migrate_test.go` | Tables of auth-server, goose table `auth_db_version` |
| `internal/auth/password.go`, `totp.go`, `recovery.go`, `refresh.go`, `lockout.go` and tests | Building blocks, moved from `auth/` |
| `internal/users/store.go`, `internal/users/store_test.go` | Invites and TOTP reset, moved from `users/`, without meta |
| `internal/config/config.go`, `internal/config/config_test.go` | Environment variables of auth-server |
| `internal/keys/keys.go`, `internal/keys/keys_test.go` | Signing keys from `AUTH_SIGNING_KEYS` |
| `internal/clients/clients.go`, `internal/clients/clients_test.go` | Client file, `op.Client` implementation |
| `internal/oidcstore/store.go` | `op.Storage` type and constructor |
| `internal/oidcstore/authrequest.go`, `authrequest_test.go` | Auth requests and codes |
| `internal/oidcstore/tokens.go`, `tokens_test.go` | Access tokens, refresh tokens, revoke, end session |
| `internal/oidcstore/userinfo.go`, `userinfo_test.go` | Clients, keys, userinfo, `email` claim |
| `internal/login/handler.go`, `internal/login/session.go`, `internal/login/secondfactor.go`, `internal/login/templates/*.html`, `internal/login/handler_test.go` | Login, TOTP, recovery code and invite pages, auth-host session |
| `internal/server/server.go`, `internal/server/flow_test.go` | Wires `op`, login pages and `/healthz`. End-to-end OIDC tests |
| `internal/admin/admin.go`, `internal/admin/import.go`, `internal/admin/*_test.go` | Admin commands |
| `cmd/auth-server/main.go` | `serve`, `migrate` and `admin` subcommands |
| `deploy/docker/auth-server.Dockerfile` | Image |
| `.github/workflows/release.yml` | Push `kyosifov/auth-server:<tag>` on a `v*` tag |
| `README.md` | Package table, auth-server, environment |

Removed: `auth/` (all files), `users/`, `sharesdb/`.

---

### Task 1: Change the module path

**Files:**
- Modify: `go.mod:1`
- Modify: `auth/handlers.go:16-17`, `syncupload/handler.go` (import of `auth`), every `_test.go` that imports `github.com/KaloyanYosifov/go-shares/...`
- Modify: `README.md` (module path line)
- Type: backend

- [ ] **Step 1: Change the path**

Change the `module` line in `go.mod` to `github.com/KaloyanYosifov/auth`. Replace `github.com/KaloyanYosifov/go-shares/` with `github.com/KaloyanYosifov/auth/` in every `.go` file. Change the module path line in `README.md`.

- [ ] **Step 2: Check that no old path stays**

Run: `grep -rn "KaloyanYosifov/go-shares" --include='*.go' --include='go.mod' .`
Expected: no output.

- [ ] **Step 3: Run the tests**

Run: `make vet test`
Expected: PASS.

### Task 2: `ratelimit` package

money-tracker uses `auth.NewIPLimiter` for its instrument search (`api/internal/httpserver/server.go:53` in money-tracker). The `auth` package becomes internal in Task 7, so the limiter moves to its own exported package.

**Files:**
- Create: `ratelimit/ratelimit.go`, `ratelimit/ratelimit_test.go`
- Modify: `auth/ratelimit.go` (remove `IPLimiter`, `ipEntry`, `limiterKey`, `LoginAttemptsPerMinute`, `idleLimiterTTL`), `auth/handlers.go:65,95,128`
- Delete: `auth/ratelimit_internal_test.go`; move `TestIPLimiter` and `TestIPLimiterRemovesIdleEntries` out of `auth/ratelimit_test.go`
- Type: backend

- [ ] **Step 1: Write the failing tests**

In `ratelimit/ratelimit_test.go`, move `TestIPLimiter`, `TestIPLimiterRemovesIdleEntries` (from `auth/ratelimit_test.go`) and `TestLimiterKey` (from `auth/ratelimit_internal_test.go`, now on the exported `Key`). Keep the assertions as they are: 10 attempts pass and the 11th fails in one minute, idle entries go after 10 minutes, and two IPv6 addresses in one /64 give the same key.

- [ ] **Step 2: Run them to see them fail**

Run: `go test ./ratelimit/`
Expected: FAIL, the package has no `NewIPLimiter` and no `Key`.

- [ ] **Step 3: Move the code**

Move `IPLimiter`, `NewIPLimiter`, `Allow`, `Len`, `LoginAttemptsPerMinute`, `idleLimiterTTL` and `ipEntry` to `ratelimit/ratelimit.go`. Export `limiterKey` as `Key(ip netip.Addr) string`, with the same doc. In `auth/handlers.go`, use `ratelimit.IPLimiter`, `ratelimit.NewIPLimiter` and `ratelimit.Key`. `Lockout` stays in `auth/ratelimit.go`.

- [ ] **Step 4: Run the tests**

Run: `make vet test`
Expected: PASS.

### Task 3: `syncdb` package

**Files:**
- Create: `syncdb/migrate.go`, `syncdb/migrations/00001_deleted_records.sql`, `syncdb/migrate_test.go`
- Type: backend

- [ ] **Step 1: Write the failing test**

In `syncdb/migrate_test.go`, add `TestMigrateCreatesDeletedRecords`: start a database with `pgtest.StartPostgres(t, pgtest.Options{Migrate: syncdb.Migrate})`, then assert that `deleted_records` exists with the columns `table_name`, `id`, `user_id`, `deleted_at` and the primary key `(table_name, id)`, that the table `sync_db_version` exists, and that `users` does not exist. Add `TestMigrateTwice`: a second `Migrate` call on the same pool returns no error.

- [ ] **Step 2: Run it to see it fail**

Run: `go test ./syncdb/`
Expected: FAIL, `syncdb.Migrate` is not defined.

- [ ] **Step 3: Write the package**

Copy `sharesdb/migrate.go` to `syncdb/migrate.go` with package `syncdb`, `TableName = "sync_db_version"` and a doc that names only `deleted_records`. The migration `00001_deleted_records.sql` has the `CREATE TABLE deleted_records` statement of `sharesdb/migrations/00001_auth.sql:49-55` and its `DROP`. It does not create `citext`.

- [ ] **Step 4: Run the test**

Run: `go test ./syncdb/`
Expected: PASS.

### Task 4: `authverify` package

**Files:**
- Create: `authverify/verifier.go`, `authverify/jwks.go`, `authverify/context.go`, `authverify/verifier_test.go`
- Type: backend

The public API:
- `type Config struct { Issuer, JWKSURL, Audience string; HTTPClient *http.Client }`. A nil `HTTPClient` means a client with a 10 second timeout.
- `func New(cfg Config) (*Verifier, error)`. It returns an error for an empty `Issuer`, `JWKSURL` or `Audience`. It does not fetch the JWKS, so an app can start while auth-server is down.
- `func (v *Verifier) RequireUser(next http.Handler) http.Handler`. It reads `Authorization: Bearer <token>`. For a valid token it puts the user ID and the email in the context and calls `next`. Else it sets `WWW-Authenticate: Bearer` and writes 401 with the JSON body `{"error":"unauthorized"}`, the shape of `auth.RequireUser` and `writeError` today (`auth/middleware.go:24-25`, `auth/handlers.go:728`).
- `func UserID(ctx context.Context) string` and `func Email(ctx context.Context) string`. Each returns `""` when the context has no user.

The check: algorithm `EdDSA` only, `iss` equals `Issuer`, `aud` contains `Audience`, `exp` is required and in the future, `sub` is not empty. Use golang-jwt v5 with a key function that finds the key by the `kid` header.

The JWKS cache: keep a map from kid to `ed25519.PublicKey`. Parse only keys with `kty` `OKP` and `crv` `Ed25519`. For an unknown kid, fetch the JWKS again, but at most once a minute. If a fetch fails, keep the old keys and reject only the token with the unknown kid. Guard the map with a mutex.

- [ ] **Step 1: Write the failing tests**

In `authverify/verifier_test.go`, start an `httptest.Server` that serves a JWKS from a list of Ed25519 keys that the test can change, and counts the requests. Sign tokens in the test with golang-jwt. Add these tests:
- `TestValidToken`: a token with the right issuer, audience `tg-api`, `sub` and `email` passes. `next` sees `UserID(ctx)` and `Email(ctx)` with the token values.
- `TestWrongAudience`: audience `mt-api` against a verifier for `tg-api` gives 401, `WWW-Authenticate: Bearer` and body `{"error":"unauthorized"}`.
- `TestOtherClientAudience`: a token with audience `[mt-api, mt-powersync]` fails at a verifier for `tg-api` and also at a verifier for `tg-powersync`.
- `TestWrongIssuer`: 401.
- `TestExpired`: a token with `exp` one second in the past gives 401.
- `TestNoBearer`: no header, a `Basic` header and an empty token each give 401.
- `TestWrongAlgorithm`: an HS256 token gives 401.
- `TestUnknownKidRefetch`: the verifier sees key A. The server adds key B. A token signed with B passes, and the server counted exactly one extra request. A second token with an unknown kid C in the same minute gives 401 and makes no request.
- `TestRotationTwoKeys`: the JWKS has keys A and B. Tokens signed with A and with B both pass.
- `TestFetchFailureKeepsKeys`: after a good fetch, the server returns 500. A token with the known kid still passes.
- `TestNewRejectsEmptyConfig`: `New` returns an error for each empty field.
- `TestNoKeysUntilFirstRequest`: `New` makes no request to the server.

- [ ] **Step 2: Run them to see them fail**

Run: `go test ./authverify/`
Expected: FAIL, the package does not exist.

- [ ] **Step 3: Write the package**

Write `verifier.go`, `jwks.go` and `context.go` with the behavior above. The package imports no other package of this module.

- [ ] **Step 4: Run the tests**

Run: `go test -race ./authverify/`
Expected: PASS.

### Task 5: `authverifytest` package

The apps and `syncupload` need signed tokens in their tests.

**Files:**
- Create: `authverify/authverifytest/issuer.go`, `authverify/authverifytest/issuer_test.go`
- Type: backend

The API:
- `func NewIssuer(t testing.TB) *Issuer`. It makes an Ed25519 key, starts an `httptest.Server` that serves the JWKS, and closes it with `t.Cleanup`.
- `func (i *Issuer) Config(audience string) authverify.Config`. It returns the issuer URL of the server, its JWKS URL and the audience.
- `func (i *Issuer) Token(t testing.TB, userID, email string, audience ...string) string`. It returns a token that is valid for 10 minutes.

- [ ] **Step 1: Write the failing test**

In `issuer_test.go`, add `TestIssuerTokenPasses`: a verifier from `authverify.New(i.Config("tg-api"))` lets a token from `i.Token(t, id, "a@example.com", "tg-api")` through, and `UserID` gives `id`.

- [ ] **Step 2: Run it to see it fail**

Run: `go test ./authverify/authverifytest/`
Expected: FAIL, the package does not exist.

- [ ] **Step 3: Write the package**

Write `issuer.go` with the API above.

- [ ] **Step 4: Run the test**

Run: `go test ./authverify/...`
Expected: PASS.

### Task 6: `syncupload` uses `authverify`

**Files:**
- Modify: `syncupload/handler.go:40,56` (doc and `auth.UserID`)
- Modify: `syncupload/handler_test.go:29-46`, `syncupload/testdata_test.go:13-21`
- Type: backend

- [ ] **Step 1: Change the tests**

In `syncupload/handler_test.go`, replace the `auth.Tokens` and `auth.NewHandlers` setup with `authverifytest.NewIssuer`. Wrap the handler with the `RequireUser` of a verifier for audience `t-api`, and make the request tokens with `Token`. In `syncupload/testdata_test.go`, the migrate function calls `syncdb.Migrate` and makes its own minimal `users` table only if a test table has a foreign key to it. Keep all assertions of the tests.

- [ ] **Step 2: Run them to see them fail**

Run: `go test ./syncupload/`
Expected: FAIL, the handler reads `auth.UserID` and gets `""`.

- [ ] **Step 3: Change the handler**

In `syncupload/handler.go`, read the user with `authverify.UserID`. Change the doc at line 40 to name `authverify.Verifier.RequireUser`.

- [ ] **Step 4: Run the tests**

Run: `go test ./syncupload/`
Expected: PASS.

### Task 7: `internal/authdb` and the move of `auth` and `users` to `internal/`

**Files:**
- Create: `internal/authdb/migrate.go`, `internal/authdb/migrations/00001_auth.sql`, `internal/authdb/migrations/00002_oidc.sql`, `internal/authdb/migrate_test.go`
- Move: `auth/password.go`, `auth/totp.go`, `auth/recovery.go`, `auth/refresh.go` and their tests to `internal/auth/`. Move `Lockout`, `ErrLocked`, `ErrBadPassword`, `MaxFailedLogins` and `LockoutDuration` from `auth/ratelimit.go` to `internal/auth/lockout.go`, with `TestUserLockout`, `TestLockoutConcurrentPasswords` and `TestLockoutCorrectPasswordTakesBackFailure`
- Move: `users/store.go`, `users/store_test.go` to `internal/users/`
- Delete: `auth/handlers.go`, `auth/middleware.go`, `auth/tokens.go`, `auth/config.go`, `auth/handlers_test.go`, `auth/handlers_limits_test.go`, `auth/middleware_test.go`, `auth/tokens_test.go`, `sharesdb/`
- Type: backend

`TestLoginTOTPConcurrentGuesses` (`auth/lockout_race_test.go:57`) tests `checkSecondFactor` through the old handlers. Task 12 writes it again against the login package. Delete it here.

`00001_auth.sql` has the `users`, `invites`, `recovery_codes` and `refresh_tokens` tables of `sharesdb/migrations/00001_auth.sql`, with these changes:
- `invites` has no `meta` column.
- `refresh_tokens` has no `device_name`. It has the new columns `client_id text NOT NULL`, `auth_session_id uuid NOT NULL REFERENCES auth_sessions (id) ON DELETE CASCADE`, `scopes text[] NOT NULL`, `audience text[] NOT NULL` and `auth_time timestamptz NOT NULL`, and an index on `auth_session_id`. `family_id` stays the token family of one client login.
- `auth_sessions` comes before `refresh_tokens`: `id uuid PRIMARY KEY`, `user_id uuid NOT NULL REFERENCES users (id) ON DELETE CASCADE`, `secret_hash bytea NOT NULL` (the SHA-256 of the cookie secret, see Task 12), `created_at`, `last_seen_at`, `expires_at timestamptz NOT NULL`, `revoked_at timestamptz`, and an index on `user_id`.

`00002_oidc.sql` has `auth_requests`: `id uuid PRIMARY KEY`, `client_id text NOT NULL`, `redirect_uri text NOT NULL`, `state text`, `nonce text`, `scopes text[] NOT NULL`, `response_type text NOT NULL`, `response_mode text`, `code_challenge text`, `code_challenge_method text`, `prompt text[]`, `max_age integer`, `login_hint text`, `pending_user_id uuid REFERENCES users (id) ON DELETE CASCADE`, `pending_until timestamptz`, `user_id uuid REFERENCES users (id) ON DELETE CASCADE`, `auth_session_id uuid REFERENCES auth_sessions (id) ON DELETE CASCADE`, `auth_time timestamptz`, `done boolean NOT NULL DEFAULT false`, `code_hash bytea UNIQUE`, `created_at timestamptz NOT NULL DEFAULT now()`, `expires_at timestamptz NOT NULL`. `pending_user_id` is the user whose password passed and whose TOTP step is still open. It replaces the MFA token of the old handlers.

`RefreshStore.Create` gets the signature `Create(ctx, userID, clientID, authSessionID string, scopes, audience []string, authTime time.Time) (RefreshToken, error)`. `RefreshToken` gets `ClientID`, `AuthSessionID`, `Scopes`, `Audience` and `AuthTime`. `Rotate` copies these columns to the new token. On reuse, `Rotate` revokes every refresh token of the same `auth_session_id` and sets `auth_sessions.revoked_at`, and returns `ErrTokenReused`. Add `RevokeAuthSession(ctx, authSessionID string) error`: it sets `revoked_at` on the session and on all its refresh tokens. Remove `ListSessions`, `RevokeSession` and `Session`, and their tests.

`users.Invite` loses `Meta`. `Store` loses `ResetMeta`. `CreateInvite` becomes `CreateInvite(ctx, email, role string) (string, error)`. Remove `TestResetTOTPCopiesLastInviteMeta`, `TestResetTOTPWithoutInviteUsesEmptyMeta` and `TestResetTOTPUsesHook`.

- [ ] **Step 1: Write the failing migration test**

In `internal/authdb/migrate_test.go`, add `TestMigrateCreatesTables`: after `authdb.Migrate`, the tables `users`, `invites`, `recovery_codes`, `refresh_tokens`, `auth_sessions`, `auth_requests` and `auth_db_version` exist, `deleted_records` does not exist, and `invites` has no `meta` column.

- [ ] **Step 2: Run it to see it fail**

Run: `go test ./internal/authdb/`
Expected: FAIL, the package does not exist.

- [ ] **Step 3: Write `internal/authdb`**

Write `migrate.go` from `sharesdb/migrate.go` with `TableName = "auth_db_version"`, and the two migrations above.

- [ ] **Step 4: Change the refresh tests first**

In the moved `internal/auth/refresh_test.go`, use `authdb.Migrate` and a helper that inserts a user and an `auth_sessions` row. Change `TestCreateAndRotate` to assert that the rotated token keeps `ClientID`, `AuthSessionID`, `Scopes`, `Audience` and `AuthTime`. Change `TestReuseRevokesFamily` to assert that a reuse also revokes a token of another client in the same auth session, and sets `auth_sessions.revoked_at`, but does not touch a token of another auth session of the same user. Add `TestRevokeAuthSession`: after the call, `Rotate` of each token of the session gives `ErrTokenRevoked`. Change `TestRevokeDuringRotate` to the new `Create` signature.

- [ ] **Step 5: Run them to see them fail**

Run: `go test ./internal/...`
Expected: FAIL, the moved code does not compile with the new signatures.

- [ ] **Step 6: Move and change the code**

Move the files. Change `RefreshStore` and `users.Store` as described. Change all moved tests to `authdb.Migrate`. Delete the old files and `sharesdb/`.

- [ ] **Step 7: Run all tests**

Run: `make vet test`
Expected: PASS. `go list ./...` shows no `auth`, `users` or `sharesdb` package at the root.

### Task 8: `internal/config`

**Files:**
- Create: `internal/config/config.go`, `internal/config/config_test.go`
- Type: backend

`Load(getenv func(string) string) (*Config, error)` reads the variables in "Environment variables of auth-server" (all except `MY_PLAYER_CLIENT_SECRET`, which `clients.Load` reads). The returned error names every missing or invalid variable, in the style of `api/internal/config/config.go` in money-tracker. `Config` has `Issuer`, `DatabaseURL`, `ListenAddr`, `SigningKeysPEM`, `ActiveKID`, `ClientsFile`, `CryptoKey [32]byte`, `TOTPEncKey []byte`, `TOTPDisabled`, `TrustedProxyCIDRs []netip.Prefix`, `CookieSecure`.

- [ ] **Step 1: Write the failing tests**

In `config_test.go`, add:
- `TestLoadValid`: a full environment loads, and `ListenAddr` defaults to `:8080`.
- `TestLoadMissing`: an empty environment gives one error that names `AUTH_ISSUER`, `DATABASE_URL`, `AUTH_SIGNING_KEYS`, `AUTH_SIGNING_KEY_ACTIVE`, `AUTH_CLIENTS_FILE`, `AUTH_CRYPTO_KEY` and `TOTP_ENC_KEY`.
- `TestTOTPDisabledOnlyOnLocalhost`: `DISABLE_TOTP=true` with `AUTH_ISSUER=https://auth.kyosifov.com` gives an error that names `DISABLE_TOTP`. With `http://localhost:8090` it loads and `TOTPDisabled` is true.
- `TestIssuerMustBeHTTPS`: `http://auth.kyosifov.com` gives an error. `http://localhost:8090` and `http://127.0.0.1:8090` load.
- `TestKeyLengths`: `TOTP_ENC_KEY` and `AUTH_CRYPTO_KEY` that do not decode to 32 bytes give errors.

- [ ] **Step 2: Run them to see them fail**

Run: `go test ./internal/config/`
Expected: FAIL, the package does not exist.

- [ ] **Step 3: Write the package**

Write `config.go` with the behavior above.

- [ ] **Step 4: Run the tests**

Run: `go test ./internal/config/`
Expected: PASS.

### Task 9: `internal/keys`

**Files:**
- Create: `internal/keys/keys.go`, `internal/keys/keys_test.go`
- Type: backend

`Parse(pemBlocks, activeKID string) (*Set, error)` reads all PKCS#8 Ed25519 PEM blocks. `Set` has `Active() (kid string, key ed25519.PrivateKey)` and `Public() map[string]ed25519.PublicKey`. The kid formula is the one of `auth/tokens.go:36-38` before Task 7: the first 16 characters of the base64url SHA-256 of the public key.

- [ ] **Step 1: Write the failing tests**

Add `TestParseTwoKeys` (two blocks give two public keys, and `Active` returns the key of `activeKID`), `TestUnknownActiveKID` (error), `TestNotEd25519` (an RSA PEM gives an error), `TestDuplicateKey` (the same block two times gives an error) and `TestNoBlocks` (error).

- [ ] **Step 2: Run them to see them fail**

Run: `go test ./internal/keys/`
Expected: FAIL.

- [ ] **Step 3: Write the package**

Write `keys.go`.

- [ ] **Step 4: Run the tests**

Run: `go test ./internal/keys/`
Expected: PASS.

### Task 10: `internal/clients`

**Files:**
- Create: `internal/clients/clients.go`, `internal/clients/clients_test.go`
- Modify: `go.mod` (add `github.com/zitadel/oidc/v3`, move `go.yaml.in/yaml/v3` to direct)
- Type: backend

`Load(path string, getenv func(string) string) (*Registry, error)` reads the client file. `Registry.Get(id) (*Client, bool)`. `Client` implements `op.Client`:
- `GetID`, `RedirectURIs`, `PostLogoutRedirectURIs` from the file.
- `ApplicationType`: `op.ApplicationTypeNative` for `public`, `op.ApplicationTypeWeb` for `confidential`.
- `AuthMethod`: `oidc.AuthMethodNone` for `public`, `oidc.AuthMethodBasic` for `confidential`.
- `ResponseTypes`: code only. `GrantTypes`: authorization code, plus refresh token when `refresh: true`.
- `LoginURL(id)`: `/login?authRequestID=<id>`.
- `AccessTokenType`: `op.AccessTokenTypeJWT`.
- `IDTokenLifetime`: 10 minutes. `DevMode`: false. `ClockSkew`: 0.
- `IsScopeAllowed`: false for every scope that is not standard. `RestrictAdditionalIdTokenScopes` and `RestrictAdditionalAccessTokenScopes` return the scopes unchanged.
- `IDTokenUserinfoClaimsAssertion`: true for `my-player`, so its ID token has the `email` claim.
- `Audience() []string` (own method): the audience from the file.
- `CheckSecret(secret string) bool` (own method): constant-time compare with the value of the env var in `secret_env`.

`Registry.AllowedOrigin(origin string) bool` reports whether the origin is in the set of the "CORS" section: the scheme, host and port of each `http` or `https` redirect URI of a `public` client. `Load` builds the set once. The compare is an exact string match.

Validation errors: a duplicate `id`, a `type` that is not `public` or `confidential`, a `public` client with `secret_env`, a `confidential` client without `secret_env` or with an empty secret, no `redirect_uris`, a redirect URI that is not absolute, and a redirect URI with `http://` on a host that is not localhost and is not a custom scheme.

- [ ] **Step 1: Write the failing tests**

Add `TestLoadValid` with the production file of "Client file format" in a file under `t.TempDir()`, and one test for each validation error. Add `TestPublicClientMethods`: for `money-tracker`, `AuthMethod` is none, `GrantTypes` has the refresh token grant and `Audience` is `[mt-api mt-powersync]`. Add `TestCheckSecret`: right and wrong secret. Add `TestAllowedOrigin`: with the production file, `https://money.kyosifov.com` and `https://todo.kyosifov.com` are allowed; `https://my-player.kyosifov.com` (a confidential client), `https://evil.example`, `https://money.kyosifov.com.evil.example`, `http://money.kyosifov.com` and the empty string are not.

- [ ] **Step 2: Run them to see them fail**

Run: `go test ./internal/clients/`
Expected: FAIL.

- [ ] **Step 3: Write the package**

Run `go get github.com/zitadel/oidc/v3@latest`, then write `clients.go`.

- [ ] **Step 4: Run the tests**

Run: `go test ./internal/clients/`
Expected: PASS.

### Task 11: `internal/oidcstore`

`Store` implements `op.Storage` and the optional `op.CanTerminateSessionFromRequest`. `New(pool, clients *clients.Registry, keys *keys.Set, now func() time.Time) *Store`.

**Files:**
- Create: `internal/oidcstore/store.go`, `authrequest.go`, `tokens.go`, `userinfo.go` and a `_test.go` for each of the last three
- Type: backend

Behavior:
- `CreateAuthRequest` stores an `auth_requests` row with a 10 minute `expires_at` and returns it. The returned type implements `op.AuthRequest`. `GetAudience` returns the client ID plus `Client.Audience()`. `GetAMR` returns `["pwd","otp"]`, or `["pwd"]` with TOTP off.
- `AuthRequestByID` returns `oidc.ErrInvalidRequest()` with the description "auth request not found" for an unknown or expired row.
- `SaveAuthCode` stores the SHA-256 of the code in `code_hash`. `AuthRequestByCode` finds the row by the hash, only when `done` is true. `DeleteAuthRequest` deletes the row, so a code works once.
- `CreateAccessToken` returns a new UUID and `now + 10 minutes`.
- `CreateAccessAndRefreshTokens` calls `RefreshStore.Create` for a new login (the request is an `op.AuthRequest`) and `RefreshStore.Rotate` when `currentRefreshToken` is set. It maps `ErrTokenReused`, `ErrTokenRevoked`, `ErrTokenExpired` and `ErrTokenInvalid` to `oidc.ErrInvalidGrant`.
- `TokenRequestByRefreshToken` finds the token without a rotation and checks that it is not revoked and not expired.
- `TerminateSessionFromRequest` reads the auth-host session from the `id_token_hint` subject and the session cookie value that the login package puts in the context, calls `RefreshStore.RevokeAuthSession`, and returns the post-logout redirect URI. `TerminateSession(userID, clientID)` revokes all refresh tokens of that user and client.
- `RevokeToken` revokes the refresh token if it belongs to the client. `GetRefreshTokenInfo` returns the user ID and token ID.
- `SigningKey` returns the active key of `keys.Set` with algorithm `EdDSA` and its kid. `KeySet` returns all public keys. `SignatureAlgorithms` returns `EdDSA`.
- `GetClientByClientID` uses the registry. `AuthorizeClientIDSecret` uses `CheckSecret`.
- `SetUserinfoFromScopes`, `SetUserinfoFromToken` and `SetIntrospectionFromToken` set `sub` and, with the `email` scope, `email` and `email_verified=true`.
- `GetPrivateClaimsFromScopes` returns `{"email": <email>}` for every client, so the access token has the `email` claim.
- `GetKeyByIDAndClientID` and `ValidateJWTProfileScopes` return an error, because no client uses JWT profile.
- `Health` pings the pool.

- [ ] **Step 1: Write the failing tests**

All tests use `pgtest.StartPostgres(t, pgtest.Options{Migrate: authdb.Migrate})`, a fixed clock and the three clients.
- `authrequest_test.go`: `TestAuthRequestRoundTrip` (create, read by ID, fields match, `GetAudience` of `todo-grande` is `[todo-grande tg-api tg-powersync]`), `TestAuthRequestExpired` (read after 11 minutes fails), `TestCodeOnlyWhenDone` (`AuthRequestByCode` fails before `done`), `TestCodeOnce` (after `DeleteAuthRequest`, the code fails), `TestCodeStoredAsHash` (the plain code is not in the table).
- `tokens_test.go`: `TestNewLoginCreatesRefresh`, `TestRotateKeepsSession`, `TestReuseIsInvalidGrant` (the second use of an old token gives `invalid_grant`, and a token of another client in the same auth session now fails too), `TestTerminateSessionRevokesAllClients` (tokens of `money-tracker` and `todo-grande` in one auth session both fail after the call), `TestRevokeOtherClientsToken` (revoke with the wrong client ID does not revoke).
- `userinfo_test.go`: `TestPrivateClaimsHaveEmail`, `TestUserinfoEmailScope` (without `email` scope, no email), `TestKeySetHasAllKeys` (two keys in the set), `TestAuthorizeClientSecret` (right secret passes for `my-player`, wrong secret and a public client fail).

- [ ] **Step 2: Run them to see them fail**

Run: `go test ./internal/oidcstore/`
Expected: FAIL.

- [ ] **Step 3: Write the store**

Write the four files. Add a compile-time check that `*Store` implements `op.Storage` and `op.CanTerminateSessionFromRequest`.

- [ ] **Step 4: Run the tests**

Run: `go test -race ./internal/oidcstore/`
Expected: PASS.

### Task 12: `internal/login`

**Files:**
- Create: `internal/login/handler.go`, `internal/login/session.go`, `internal/login/secondfactor.go`, `internal/login/templates/login.html`, `totp.html`, `recovery.html`, `invite.html`, `invite_totp.html`, `recovery_codes.html`, `error.html`, `internal/login/handler_test.go`, `internal/login/secondfactor_test.go`
- Type: backend

`New(Deps) *Handler` with `Deps{Pool, Users *users.Store, Refresh *auth.RefreshStore, Lockout *auth.Lockout, Limiter *ratelimit.IPLimiter, ClientIP, TOTPKey, TOTPDisabled, CookieSecure, Issuer, Callback func(ctx context.Context, authRequestID string) string, Now}`. `Callback` is `op.AuthCallbackURL(provider)`. `Register(mux)` adds the routes below.

The auth-host session (`session.go`): the cookie `auth_session` holds `<session uuid>.<secret>`, where the secret is 32 random bytes in base64url. The `auth_sessions` row stores only the SHA-256 of the secret in `secret_hash`, and the lookup compares the hashes in constant time. Cookie flags: `HttpOnly`, `Secure` (from `CookieSecure`), `SameSite=Lax`, `Path=/`, no `Domain`. Lifetime 30 days after the last use. A session is valid when it is not revoked and not expired.

Routes:
- `GET /login?authRequestID=`: if the auth request does not exist or is done, show `error.html` with status 400. If a valid session cookie exists, finish the request for the session user (see "Finish"). Else, if the request `prompt` has `none`, redirect to the client redirect URI with `error=login_required` and the `state`. Else show `login.html`.
- `POST /login`: rate limit by `ratelimit.Key(ClientIP(r))` (429 page when blocked). Check the email and password with the dummy-hash rule and `Lockout.CheckPassword`, as `auth/handlers.go:317-378` did. On success with TOTP on, set `pending_user_id` and `pending_until = now + 5 minutes` on the auth request and redirect to `/login/totp?authRequestID=`. With TOTP off, reset the lockout and finish. A user with `totp_enabled = false` gets the "setup incomplete" message.
- `GET /login/totp` and `POST /login/totp`: the request must have a `pending_user_id` and a `pending_until` in the future. The POST checks the code with `checkSecondFactor` and finishes on success. The page links to `/login/recovery`.
- `GET /login/recovery` and `POST /login/recovery`: the same with a recovery code.
- `GET /invite?token=` and `POST /invite`: check the invite, set the password and a new TOTP secret, as `inviteAccept` did (`auth/handlers.go:142-228`), then show `invite_totp.html` with the otpauth URL and the secret. `POST /invite/confirm` checks the TOTP code, as `inviteConfirm` did (`auth/handlers.go:230-315`), without the hook, and shows `recovery_codes.html`. These pages do not need an auth request. After the confirm, the user goes to the app and logs in.
- All POST routes check that the `Origin` header equals the issuer origin, else 403.

`checkSecondFactor` moves from `auth/handlers.go:440-496` to `secondfactor.go` without change of behavior.

"Finish": in one transaction, create an `auth_sessions` row if the request has no valid session yet (and set the cookie), set `user_id`, `auth_session_id`, `auth_time` and `done = true` on the auth request, clear `pending_user_id`, then redirect to `Callback(ctx, authRequestID)`.

- [ ] **Step 1: Write the failing tests**

Use `httptest`, `pgtest` with `authdb.Migrate`, a cookie jar and a fake `Callback` that returns `/callback?id=<id>`. Create auth requests through `oidcstore.Store.CreateAuthRequest`.
- `TestLoginPasswordThenTOTP`: right password, then right code, redirect to `/callback`, the request is done, `auth_session` cookie is set with `HttpOnly`, `Secure`, `SameSite=Lax` and no `Domain`.
- `TestLoginWrongPassword`: page shows the error, `failed_logins` is 1.
- `TestLoginUnknownEmail`: same answer as a wrong password.
- `TestLoginLocked`: after 5 failures, the right password gives the locked message.
- `TestTOTPWithoutPassword`: `POST /login/totp` without `pending_user_id` gives 400.
- `TestTOTPPendingExpired`: after 6 minutes, the code is refused.
- `TestRecoveryCode`: a recovery code finishes the login and is used once.
- `TestSSOSkipsLogin`: after one login, a second auth request with the same cookie jar is done on `GET /login` with no form.
- `TestPromptNone`: without a cookie, `prompt=none` redirects to the client redirect URI with `error=login_required` and the state.
- `TestRevokedSessionShowsLogin`: after `RevokeAuthSession`, `GET /login` shows the form.
- `TestOriginCheck`: a POST with `Origin: https://evil.example` gives 403.
- `TestRateLimit`: the 11th POST in a minute from one IP gives 429.
- `TestInviteFlow`: accept, confirm with a valid code, the recovery codes show, `totp_enabled` is true.
- `TestTOTPDisabled`: with `TOTPDisabled`, the password alone finishes the login.
- In `secondfactor_test.go`: `TestLoginTOTPConcurrentGuesses`, the test of `auth/lockout_race_test.go:57` written against `checkSecondFactor`: concurrent wrong codes never pass the lock.

- [ ] **Step 2: Run them to see them fail**

Run: `go test ./internal/login/`
Expected: FAIL.

- [ ] **Step 3: Write the package**

Write the handler, the session code, `secondfactor.go` and the templates. The templates are plain HTML forms with no JavaScript, embedded with `//go:embed templates/*.html`.

- [ ] **Step 4: Run the tests**

Run: `go test -race ./internal/login/`
Expected: PASS.

### Task 13: `internal/server` and the end-to-end OIDC flow

**Files:**
- Create: `internal/server/server.go`, `internal/server/flow_test.go`
- Modify: `go.mod` (`github.com/rs/cors` becomes a direct dependency)
- Type: backend

`New(cfg *config.Config, pool *pgxpool.Pool, logger *slog.Logger) (*http.Server, error)`:
1. Load the keys (`keys.Parse`) and the clients (`clients.Load`).
2. Make the `oidcstore.Store` and `op.NewProvider` with `op.Config{CryptoKey: cfg.CryptoKey, CodeMethodS256: true, AuthMethodPost: false, GrantTypeRefreshToken: true, SupportedScopes: openid, email, offline_access}` and `op.StaticIssuer(cfg.Issuer)`. Add `op.WithAllowInsecure()` only when the issuer is a localhost URL.
   Pass `op.WithCORSOptions` with `cors.Options{AllowOriginFunc: registry.AllowedOrigin, AllowedMethods: GET, POST, AllowedHeaders: Authorization, Content-Type, AllowCredentials: false, MaxAge: 600}` (`github.com/rs/cors`, which `op` uses). This is necessary: the `op` default (`defaultCORSOptions` in `pkg/op/op.go`) allows every origin with credentials. The option applies to all `op` routes, which include `/oauth/token`, `/revoke`, `/end_session` and `/keys`. The login routes are outside the `op` router and get no CORS headers.
3. Mount the provider at `/`, the login routes and `GET /healthz`.
4. The end-session cookie value goes from the request to `TerminateSessionFromRequest` through the context. After a logout, delete the `auth_session` cookie.

- [ ] **Step 1: Write the failing tests**

In `flow_test.go`, start `httptest.NewServer` with the server, a localhost issuer, `pgtest` with `authdb.Migrate`, two keys and the three clients. Make a user with a TOTP secret. Drive the browser part with an `http.Client` with a cookie jar that does not follow the redirect to the client. Exchange codes with `rp.CodeExchange` and refresh with `rp.RefreshTokens` of `github.com/zitadel/oidc/v3/pkg/client/rp`, using `rp.WithCodeVerifier`.
- `TestCORSPreflight`: for each of `/oauth/token`, `/revoke`, `/end_session` and `/keys`, an `OPTIONS` request with `Origin: https://todo.kyosifov.com` and `Access-Control-Request-Method: POST` gets `Access-Control-Allow-Origin: https://todo.kyosifov.com` and no `Access-Control-Allow-Credentials`. The same request with `Origin: https://evil.example` gets no `Access-Control-Allow-Origin` header. The test uses the production client file, with the issuer changed to the test server.
- `TestCORSLoginPage`: an `OPTIONS` request to `/login` with `Origin: https://todo.kyosifov.com` gets no `Access-Control-Allow-Origin` header.
- `TestDiscovery`: the document lists the paths of "Shared names" and `code_challenge_methods_supported` has `S256`.
- `TestCodePKCE`: login for `money-tracker`, exchange with the right verifier gives an access token. Check it with `authverify` (audience `mt-api` passes, `mt-powersync` passes, `tg-api` fails), `sub` is the user ID, `email` is set, the lifetime is 10 minutes, and a refresh token is present.
- `TestWrongVerifier`: the exchange fails with `invalid_grant`.
- `TestNoPKCE`: a public client without `code_challenge` gets an error from `/authorize`.
- `TestExactRedirectURI`: a redirect URI with an extra path or query part gets an error page, not a redirect.
- `TestCodeReuse`: the second exchange of one code fails.
- `TestRefreshRotation`: a refresh gives a new refresh token. The old one then fails, and after that the new one fails too (reuse revokes the session).
- `TestSSOSecondClient`: after the `money-tracker` login, the `todo-grande` auth request finishes with no login form, and its token has audience `tg-api`.
- `TestEndSessionRevokesAllClients`: after `/end_session` with the `id_token_hint` of `money-tracker`, the refresh tokens of `money-tracker` and of `todo-grande` both fail, and the next `/authorize` shows the login form.
- `TestMyPlayerConfidential`: login for `my-player` with scopes `openid email` and redirect URI `https://my-player.kyosifov.com/api/oidc/callback`. Code exchange with the client secret passes. A wrong secret fails. The ID token has `email`. The access token passes no `authverify` verifier for `mt-api` or `tg-api`.
- `TestKeyRotation`: tokens signed before an active-key change (same two keys, other `AUTH_SIGNING_KEY_ACTIVE`) still pass `authverify`.

- [ ] **Step 2: Run them to see them fail**

Run: `go test ./internal/server/`
Expected: FAIL.

- [ ] **Step 3: Write the server**

Write `server.go` with the behavior above.

- [ ] **Step 4: Run the tests**

Run: `go test -race ./internal/server/`
Expected: PASS.

### Task 14: Admin commands and the money-tracker import

**Files:**
- Create: `internal/admin/admin.go`, `internal/admin/import.go`, `internal/admin/admin_test.go`, `internal/admin/import_test.go`
- Type: backend

Commands (each gets the `authdb` pool and an `io.Writer`):
- `Invite(ctx, email)`: `users.Store.CreateInvite(email, "user")`, then print `<issuer>/invite?token=<token>`.
- `ResetTOTP(ctx, email)`: `users.Store.ResetTOTP`, revoke all auth sessions of the user, print the new invite link.
- `RevokeSessions(ctx, email)`: set `revoked_at` on all auth sessions of the user and `RevokeAllForUser`, then print the count.
- `CreateUser(ctx, email, password, totpSecret string)`: only for test stacks. It returns an error and writes nothing unless the configured issuer is a localhost URL (the same check as `DISABLE_TOTP` in Task 8). It hashes the password with `auth.HashPassword` and inserts an active user with role `user`. If `totpSecret` (base32) is not empty, it seals the secret with `secretbox.Seal(TOTPEncKey, secret, userID)`, as the invite enrol does, and sets `totp_enabled = true`. If `totpSecret` is empty, it sets `totp_enabled = true` with no secret, so the user can log in only when `DISABLE_TOTP` is on. An existing email gives an error. It prints the user ID.
- `ImportMoneyTracker(ctx, fromDSN)`: open the money-tracker database read-only. In one transaction of auth-db: copy `users` (`id`, `email`, `password_hash`, `totp_secret_enc`, `totp_enabled`, `totp_last_step`, `role`, `created_at`; `failed_logins` = 0, `locked_until` = NULL) with `ON CONFLICT (id) DO NOTHING`, and `recovery_codes` with `ON CONFLICT DO NOTHING`. If a user with the same email and another ID exists, stop and roll back with an error that names the email. Do not copy `invites` or `refresh_tokens`. Print `users: <copied>/<total>, recovery_codes: <copied>/<total>`.

- [ ] **Step 1: Write the failing tests**

- `admin_test.go`: `TestInvitePrintsLink` (the output starts with `<issuer>/invite?token=` and the token passes `users.Store.CheckInvite`), `TestResetTOTPRevokesSessions` (after the call, `totp_enabled` is false, every auth session of the user has `revoked_at`, and a new invite link is printed), `TestRevokeSessions` (two sessions revoked, output names the count 2, a session of another user stays valid).
- `admin_test.go`, `TestCreateUserCanLogIn`: with a localhost issuer, `CreateUser` with a password and a base32 TOTP secret. Then the flow of Task 13 (`rp.CodeExchange` for `money-tracker`) finishes a login with that password and a TOTP code from the secret, and the access token has the printed user ID as `sub`.
- `admin_test.go`, `TestCreateUserRefusedOnNonLocalhost`: with issuer `https://auth.kyosifov.com`, `CreateUser` returns an error and the `users` table stays empty.
- `admin_test.go`, `TestCreateUserDuplicateEmail`: a second call with the same email returns an error.
- `import_test.go`: start two databases with `pgtest`. Make the source with the money-tracker auth tables (the `users` and `recovery_codes` statements of `sharesdb/migrations/00001_auth.sql` before Task 7, written into the test). Seed a user whose TOTP secret is sealed with `secretbox.Seal(key, secret, userID)` and two recovery codes.
  - `TestImportCopiesUsers`: same UUID, same password hash, counts printed.
  - `TestImportThenLogin`: after the import, the server of Task 13 with the same `TOTP_ENC_KEY` finishes a login with the password and a TOTP code, and a second login with a recovery code.
  - `TestImportIdempotent`: a second run copies 0 and has no error.
  - `TestImportEmailConflict`: an auth-db user with the same email and another ID makes the import fail, and nothing is copied.

- [ ] **Step 2: Run them to see them fail**

Run: `go test ./internal/admin/`
Expected: FAIL.

- [ ] **Step 3: Write the commands**

Write `admin.go` and `import.go`.

- [ ] **Step 4: Run the tests**

Run: `go test ./internal/admin/`
Expected: PASS.

### Task 15: `cmd/auth-server`

**Files:**
- Create: `cmd/auth-server/main.go`
- Type: backend

Subcommands:
- `serve` (the default): `config.Load(os.Getenv)`, open the pool, `authdb.Migrate`, `server.New`, `ListenAndServe`, and a clean shutdown on SIGTERM.
- `migrate`: open the pool with `DATABASE_URL`, run `authdb.Migrate`, and exit with code 0. The compose stacks of the apps run it as a one-shot `auth-migrate` service before `serve`. It needs only `DATABASE_URL`.
- `admin invite --email <e>`, `admin reset-totp --email <e>`, `admin revoke-sessions --email <e>`, `admin import-money-tracker --from-dsn <dsn>`, `admin create-user --email <e> --password <p> [--totp-secret <base32>]`: these need only `DATABASE_URL` and `AUTH_ISSUER`. `import-money-tracker`, `reset-totp` and `create-user` with `--totp-secret` also need `TOTP_ENC_KEY`. A missing flag prints the usage and exits with code 2.

- [ ] **Step 1: Build**

Run: `go build ./cmd/auth-server && ./auth-server admin invite`
Expected: the usage text and exit code 2.

- [ ] **Step 2: Run all tests**

Run: `make vet test`
Expected: PASS.

### Task 16: Image and release

**Files:**
- Create: `deploy/docker/auth-server.Dockerfile`, `.github/workflows/release.yml`
- Type: backend

The Dockerfile follows `deploy/docker/api.Dockerfile` of todo-grande: `golang:1.26.11` build stage with `GOWORK=off`, `CGO_ENABLED=0`, `-trimpath -ldflags="-s -w"`, output `/out/auth-server`, then `gcr.io/distroless/static-debian12:nonroot`, `USER 65532:65532`, `EXPOSE 8080`, `ENTRYPOINT ["/auth-server"]`, `CMD ["serve"]`. The build context is the repo root, so `COPY go.mod go.sum` and the source from the root.

`release.yml` follows `.github/workflows/release.yml` of todo-grande with the same pinned action SHAs, one image, file `deploy/docker/auth-server.Dockerfile`, platforms `linux/amd64,linux/arm64` and tag `kyosifov/auth-server:${{ github.ref_name }}`.

- [ ] **Step 1: Build the image**

Run: `docker build -f deploy/docker/auth-server.Dockerfile -t auth-server:dev .`
Expected: the build passes.

- [ ] **Step 2: Start the image without config**

Run: `docker run --rm auth-server:dev`
Expected: exit code not 0, and the error names `AUTH_ISSUER`, `DATABASE_URL` and the other required variables.

### Task 17: README

**Files:**
- Modify: `README.md`
- Type: backend

- [ ] **Step 1: Write the README**

Change the title to `auth` and the first line to say that the repo has the auth-server and the shared Go packages of money-tracker, todo-grande and my-player. Change the package table to `authverify`, `authverify/authverifytest`, `syncdb`, `syncupload`, `ratelimit`, `secretbox`, `httpx` and `pgtest`. Add a section "auth-server" with the endpoints of "Shared names", the environment table, the client file format, the CORS rule and the admin commands. Say that `admin create-user` works only with a localhost issuer and is for test stacks. Replace the "sharesdb migrations" section with a "syncdb migrations" section: `syncdb.Migrate` creates `deleted_records` and records its version in `sync_db_version`. An app that already has `deleted_records` from its own migrations (money-tracker) must not call it.

- [ ] **Step 2: Check the names**

Run: `grep -n "sharesdb\|go-shares\|auth\.Handlers" README.md`
Expected: no output.

- [ ] **Step 3: Tag**

After all tests pass, tag `v0.2.0` so the app plans can pin it.
