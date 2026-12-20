# Auth Server Gaps Implementation Plan

**Goal:** Close the operations, account and hardening gaps of auth-server before the first deploy: security headers, five review fixes, a disable switch for users, a cleanup loop, Prometheus metrics and a sessions page on the auth host.

**Architecture:** All server changes stay in this repo. The new code goes into two new packages (`internal/metrics` and `internal/cleanup`) and into the existing `internal/login`, `internal/auth`, `internal/oidcstore`, `internal/admin`, `internal/clients` and `internal/server` packages. The sessions page is an OIDC client of the same server. `internal/clients` adds the client `account` in code with a random secret, so `clients.yaml` and the SOPS secrets do not change. Metrics use a second listener on port 9090 that the public HTTPRoute does not reach. The manifests in `home-infrastructure` add the port, the scrape and two alerts.

**Tech Stack:** Go 1.26, `github.com/zitadel/oidc/v3` op, pgx v5, goose migrations, `html/template`, the Prometheus text format written by hand (no `client_golang`), Kubernetes manifests with the prometheus-operator `ServiceMonitor`.

---

## Decisions

- A forgotten password uses `auth-server admin reset-totp --email <email>`. That command already prints a 24 h link where the user sets a new password and a new TOTP, and it ends all sessions. This plan adds no `reset-password` command.
- A disabled user cannot log in, cannot exchange a code and cannot refresh. All sessions and refresh tokens end. An access token that exists stays valid until it expires (at most 10 minutes). The data in the apps stays.
- The sessions page shows sessions only. It has no password change, no TOTP reset and no new recovery codes. These stay with the admin commands.
- The cleanup never deletes an auth session that still has a refresh token that is not expired. `refresh_tokens.auth_session_id` has `ON DELETE CASCADE`, so a delete of such a session logs the user out of the apps. The cleanup also keeps the rotated rows of a token family until the whole family is dead, because `Rotate` needs them to see a token reuse.
- `/metrics` is on `METRICS_ADDR` (default `:9090`), never on the main listener. The HTTPRoute sends every path to port 8080, so a route on the main mux is public.

## Preconditions

1. The branch is `plan/auth-gaps`, made from `plan/central-auth`. In `home-infrastructure`, the branch is `plan/auth-gaps`, made from `plan/central-auth`.
2. The template change with `internal/login/templates/style.html` is committed before Task 3 starts. Task 3 computes the CSP hash of that `<style>` block. Each page has one `<style>` block, no `<script>`, no `style=` attribute and no `<img>`.
3. The Postgres tests use testcontainers. On a machine with Colima, set `DOCKER_HOST=unix://$HOME/.colima/default/docker.sock` before `make test`.

## File structure

| File | Responsibility |
|---|---|
| `internal/authdb/migrations/00004_account_and_disable.sql` | `users.disabled_at`, `auth_sessions.user_agent` and `auth_sessions.started_at` |
| `authverify/verifier.go` | Accept the `Bearer` scheme in any letter case |
| `internal/oidcstore/authrequest.go` | Refuse a `max_age` above the int32 range |
| `internal/login/handler.go` | `max_age=0` fix, `response_mode` and `iss` on `login_required`, revoke of a replaced session, the disable check in `finish`, login counters, the account routes |
| `internal/login/headers.go` | `SecurityHeaders` middleware and the CSP |
| `internal/clients/clients.go` | `FormActionSources`, `AddAccountClient` |
| `internal/auth/refresh.go` | `ErrUserDisabled` in `Create` and `Rotate`, `RevokeOtherAuthSessions` |
| `internal/oidcstore/tokens.go` | The disable check at code exchange, token counters |
| `internal/admin/admin.go`, `cmd/auth-server/main.go` | `admin disable-user`, `admin enable-user`, refuse `reset-totp` for a disabled user |
| `internal/metrics/metrics.go` | `CounterVec`, `Gauge` and the `/metrics` handler |
| `internal/cleanup/cleanup.go` | One cleanup pass and the loop |
| `internal/config/config.go` | `METRICS_ADDR` |
| `internal/login/session.go` | `user_agent` and `started_at` at session start |
| `internal/login/account.go`, `internal/login/templates/account.html` | The sessions page |
| `internal/server/server.go` | Wiring of headers, account client, account routes and the metrics server |
| `README.md` | The admin commands, the password reset, the sessions page and the metrics |
| `home-infrastructure/k8s/auth/server.yaml`, `home-infrastructure/k8s/auth/network-policy.yaml`, `home-infrastructure/k8s/prometheus/servicemonitors/auth-server.yaml`, `home-infrastructure/k8s/prometheus/alerts.yaml` | Metrics port, scrape and alerts |

## Tasks

### Task 1: Migration for disable and the session list

**Files:**
- Create: `internal/authdb/migrations/00004_account_and_disable.sql`
- Test: `internal/authdb/migrate_test.go`
- Type: backend

- [ ] **Step 1: Write the failing test**

In `internal/authdb/migrate_test.go`, add `TestMigrateAccountAndDisable`. Run `Migrate` on a new test database. Assert that `users.disabled_at` exists as a nullable `timestamptz`. Assert that `auth_sessions.user_agent` is `text NOT NULL` with the default `''`, and that `auth_sessions.started_at` is `timestamptz NOT NULL` with a default. Read the columns from `information_schema.columns`, the same way the existing tests of this file do.

- [ ] **Step 2: Run the test to make sure it fails**

Run: `go test ./internal/authdb/ -run TestMigrateAccountAndDisable -v`
Expected: FAIL, the column `disabled_at` is not found.

- [ ] **Step 3: Write the migration**

Create `00004_account_and_disable.sql` with a goose Up part and a Down part.
- Up: add `users.disabled_at timestamptz`. Add `auth_sessions.user_agent text NOT NULL DEFAULT ''`. Add `auth_sessions.started_at timestamptz`, set it to `created_at` for the existing rows, then set it `NOT NULL` with `DEFAULT now()`.
- Add a short comment above each column: `disabled_at` is set by `admin disable-user`. `started_at` is the first login of the session, and `created_at` stays the time of the last login.
- Down: drop the three columns.

- [ ] **Step 4: Run the test to make sure it passes**

Run: `go test ./internal/authdb/ -v`
Expected: PASS.

- [ ] **Step 5: Commit**

Commit with the message `Task 1: Migration for disable and the session list`.

---

### Task 2: The five review fixes

**Files:**
- Modify: `authverify/verifier.go:70`
- Modify: `internal/oidcstore/authrequest.go:74-78`
- Modify: `internal/login/handler.go:188-216` (`loginRequest`, `loadRequest`), `:311-336` (`sessionUsable`, `redirectLoginRequired`), `:490-537` (`finish`)
- Test: `authverify/verifier_test.go`, `internal/oidcstore/authrequest_test.go`, `internal/login/handler_test.go`
- Type: backend

- [ ] **Step 1: Write the failing tests**

- In `authverify/verifier_test.go`, add `TestBearerSchemeAnyCase`. For each of `Bearer`, `bearer` and `BEARER`, send a valid token with that scheme through `RequireUser`. Assert status 200. Also send `Basic <token>` and assert 401.
- In `internal/oidcstore/authrequest_test.go`, add `TestMaxAgeTooLarge`. Call `CreateAuthRequest` with `MaxAge` set to 2147483648. Assert that the error is an `*oidc.Error` with the type `invalid_request`, and that no row is in `auth_requests`. Add a second case with 2147483647 and assert no error.
- In `internal/login/handler_test.go`, add these tests. Use the existing helpers of the file to make an auth request, a session cookie and a fixed clock.
  - `TestMaxAgeZeroAsksForLogin`: a request with `max_age=0` and a session whose `created_at` equals the fixed now. Assert that `GET /login` shows `login.html` (status 200) and does not redirect.
  - `TestLoginRequiredFragment`: a request with `prompt=none`, `response_mode=fragment`, a state and no session. Assert a 303 to the redirect URI where the fragment (not the query) has `error=login_required`, the state and `iss` set to the issuer.
  - `TestLoginRequiredQueryHasIss`: the same with no `response_mode`. Assert that the query has `error`, `state` and `iss`.
  - `TestOtherUserLoginRevokesOldSession`: the browser has a valid session of user A. User B logs in on a new request. Assert that the `auth_sessions` row of A has `revoked_at` set, that the refresh tokens of that session are still not revoked, and that the cookie is the new session of B.

- [ ] **Step 2: Run the tests to make sure they fail**

Run: `go test ./authverify/ ./internal/oidcstore/ ./internal/login/ -run 'TestBearerSchemeAnyCase|TestMaxAgeTooLarge|TestMaxAgeZeroAsksForLogin|TestLoginRequired|TestOtherUserLoginRevokesOldSession' -v`
Expected: FAIL. The lowercase scheme gets 401, the large `max_age` gives a database error, `max_age=0` finishes the request, the fragment and `iss` are missing, and the old session is not revoked.

- [ ] **Step 3: Write the fixes**

- `authverify/verifier.go`: split the header at the first space. Accept the request when the first part equals `Bearer` with `strings.EqualFold` and the rest is not empty.
- `internal/oidcstore/authrequest.go`: before the insert, return `oidc.ErrInvalidRequest().WithDescription("max_age is too large")` when `*req.MaxAge` is above `math.MaxInt32`.
- `internal/login/handler.go`:
  - In `sessionUsable`, use `>=` for the `max_age` check, so `max_age=0` always asks for a login.
  - Add `responseMode` to `loginRequest`, and read `COALESCE(response_mode, '')` in `loadRequest`.
  - Keep `d.Issuer` in a new `issuer` field of `Handler`. In `redirectLoginRequired`, build the values `error`, `state` (when set) and `iss` (the full issuer URL). Put them in the fragment when `responseMode` is `fragment`, else in the query.
  - In `finish`, when `sess` is not nil and `sess.userID` is not `userID`, set `revoked_at` on the old `auth_sessions` row in the same transaction before `createSession`. Do not revoke its refresh tokens: the apps of user A keep their logins. Write one comment line with this rule.

- [ ] **Step 4: Run the tests to make sure they pass**

Run: `go test ./authverify/ ./internal/oidcstore/ ./internal/login/ -v`
Expected: PASS.

- [ ] **Step 5: Commit**

Commit with the message `Task 2: The five review fixes`.

---

### Task 3: Security headers on the auth-host pages

**Files:**
- Create: `internal/login/headers.go`
- Modify: `internal/clients/clients.go` (add `FormActionSources`)
- Modify: `internal/server/server.go:91-98,108`
- Test: `internal/login/headers_test.go`, `internal/clients/clients_test.go`, `internal/server/flow_test.go`
- Type: backend

- [ ] **Step 1: Write the failing tests**

- In `internal/clients/clients_test.go`, add `TestFormActionSources`. Load the valid test file of the existing tests. Assert that `FormActionSources()` returns a sorted list with no duplicates. It holds the `scheme://host[:port]` origin of every `http` and `https` redirect URI of every client (public and confidential), and `<scheme>:` for every custom scheme, for example `moneytracker:`.
- In `internal/login/headers_test.go`, add:
  - `TestSecurityHeaders`: wrap a handler that renders `login.html` with `SecurityHeaders([]string{"https://app.example", "myapp:"})`. Assert the header `Content-Security-Policy` is exactly `default-src 'none'; style-src '<StyleHash()>'; img-src data:; form-action 'self' https://app.example myapp:; frame-ancestors 'none'; base-uri 'none'`. Also assert `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff` and `Referrer-Policy: strict-origin-when-cross-origin`. With `no-referrer` or `same-origin`, a browser sends `Origin: null` on the login POST and on the op `form_post` POST to the app, and the Origin check refuses it.
  - `TestStyleHashMatchesPage`: render `login.html`, take the text between `<style>` and `</style>`, and compute `sha256-` plus its standard base64 SHA-256. Assert that it equals `StyleHash()` without the quotes.
- In `internal/server/flow_test.go`, add `TestLoginPageHasCSP`: start the full test server, open `/authorize` for `money-tracker`, follow to `/login`, and assert that the `/login` answer has `frame-ancestors 'none'` in its CSP. Also assert that `GET /.well-known/openid-configuration` has no `Content-Security-Policy` header, so the op routes stay unchanged.

- [ ] **Step 2: Run the tests to make sure they fail**

Run: `go test ./internal/clients/ ./internal/login/ ./internal/server/ -run 'TestFormActionSources|TestSecurityHeaders|TestStyleHashMatchesPage|TestLoginPageHasCSP' -v`
Expected: FAIL, `FormActionSources`, `SecurityHeaders` and `StyleHash` are not defined.

- [ ] **Step 3: Write the code**

- `internal/clients/clients.go`: add `(*Registry).FormActionSources() []string` as the tests describe. Fill the list in `Load`.
- `internal/login/headers.go`:
  - `StyleHash()` renders the template `style` once (with `sync.OnceValue`), takes the text between `<style>` and `</style>`, and returns `'sha256-<base64>'`. It panics when the template has no `<style>` block, so a broken template stops the start.
  - `SecurityHeaders(formAction []string) func(http.Handler) http.Handler` sets the four headers of the test on every answer, before `next` runs.
  - The `form-action` list needs the app origins, because Chrome checks `form-action` on the redirect to the app after the login POST.
- `internal/server/server.go`: wrap `loginMux` and the `/authorize/callback` handler with `login.SecurityHeaders(registry.FormActionSources())`. Do not wrap `provider`, `/authorize`, `/end_session` or `/healthz`. The op `form_post` page has an inline script that the CSP blocks. On `/authorize/callback`, the error page of `RequireBrowser` gets the headers. The op answer gets no CSP and gets `Referrer-Policy: origin`, because only that policy keeps the `Origin` header on a `form_post` POST from https to an http app.

- [ ] **Step 4: Run the tests to make sure they pass**

Run: `go test ./internal/clients/ ./internal/login/ ./internal/server/ -v`
Expected: PASS.

- [ ] **Step 5: Commit**

Commit with the message `Task 3: Security headers on the auth-host pages`.

---

### Task 4: Block disabled users at every step

**Files:**
- Modify: `internal/auth/refresh.go:19-24,53-81,87-174`
- Modify: `internal/oidcstore/tokens.go:61-72,99-106`
- Modify: `internal/login/handler.go:36-53,490-537`
- Test: `internal/auth/refresh_test.go`, `internal/oidcstore/tokens_test.go`, `internal/login/handler_test.go`
- Type: backend

- [ ] **Step 1: Write the failing tests**

Each test sets `users.disabled_at` directly with SQL.
- In `internal/auth/refresh_test.go`:
  - `TestCreateRefusesDisabledUser`: `Create` for a disabled user returns `ErrUserDisabled`, and `refresh_tokens` has no row for the user.
  - `TestRotateRefusesDisabledUser`: create a token, disable the user, call `Rotate`. Assert `ErrUserDisabled`, and assert that the token is not replaced (`replaced_by` is null).
- In `internal/oidcstore/tokens_test.go`:
  - `TestCodeExchangeRefusesDisabledUser`: finish an auth request for the user, disable the user, call `CreateAccessAndRefreshTokens` with the request. Assert an `*oidc.Error` of type `invalid_grant`. Do the same for `CreateAccessToken` (the `my-player` path with no refresh token).
  - `TestRefreshErrorMapsDisabled`: `refreshError(auth.ErrUserDisabled)` is `invalid_grant`.
- In `internal/login/handler_test.go`:
  - `TestDisabledUserCannotFinishLogin`: disable the user, post a correct password (with `DISABLE_TOTP` in the test deps). Assert status 403 with the text `This account is disabled.`, and assert that the auth request is not done.
  - `TestDisabledUserSSOStops`: a valid session of a user that is then disabled. `GET /login` for a new request shows status 403 with the same text.

- [ ] **Step 2: Run the tests to make sure they fail**

Run: `go test ./internal/auth/ ./internal/oidcstore/ ./internal/login/ -run 'Disabled' -v`
Expected: FAIL, `ErrUserDisabled` is not defined.

- [ ] **Step 3: Write the code**

- `internal/auth/refresh.go`:
  - Add `ErrUserDisabled = errors.New("user is disabled")`.
  - `Create` runs in a transaction. It reads `disabled_at` with `SELECT disabled_at FROM users WHERE id = $1 FOR KEY SHARE`, returns `ErrUserDisabled` when it is set, and then inserts the token.
  - `Rotate` reads `disabled_at` in its existing user lock query (line 106) and returns `ErrUserDisabled` when it is set.
  - `FOR KEY SHARE` waits for the `FOR UPDATE` lock of a disable, so a token cannot slip in after the disable commits. Keep the existing comment on the lock order.
- `internal/oidcstore/tokens.go`:
  - `consumeAuthRequest` deletes the row with `RETURNING user_id`, then reads `disabled_at` of that user. When it is set, it returns `oidc.ErrInvalidGrant().WithDescription("user is disabled")`. Both token paths use this function.
  - `refreshError` also maps `auth.ErrUserDisabled` to `invalid_grant`.
- `internal/login/handler.go`:
  - Add `msgDisabled = "This account is disabled."`.
  - In `finish`, inside the transaction and before the session work, read `disabled_at` of `userID` with `FOR KEY SHARE`. When it is set, render `msgDisabled` with status 403 and stop. `finish` is the one step that all logins pass: password without TOTP, the second factor and the SSO path.

- [ ] **Step 4: Run the tests to make sure they pass**

Run: `go test ./internal/auth/ ./internal/oidcstore/ ./internal/login/ -v`
Expected: PASS.

- [ ] **Step 5: Commit**

Commit with the message `Task 4: Block disabled users at every step`.

---

### Task 5: `admin disable-user` and `admin enable-user`

**Files:**
- Modify: `internal/admin/admin.go`
- Modify: `cmd/auth-server/main.go:131-198`
- Test: `internal/admin/admin_test.go`
- Type: backend

- [ ] **Step 1: Write the failing tests**

In `internal/admin/admin_test.go`, add:
- `TestDisableUser`: a user with one auth session and one refresh token. Call `DisableUser`. Assert that `disabled_at` is set, that the session and the token have `revoked_at` set, and that the output is `disabled <email>, revoked sessions: 1`.
- `TestDisableUserTwice`: a second call does not change `disabled_at` and prints `revoked sessions: 0`.
- `TestEnableUser`: a disabled user with `failed_logins = 5` and `locked_until` in the future. Call `EnableUser`. Assert that `disabled_at`, `locked_until` are null, `failed_logins` is 0, and the output is `enabled <email>`.
- `TestResetTOTPRefusesDisabledUser`: `ResetTOTP` for a disabled user returns the error `user <email> is disabled, run admin enable-user first`. No invite row is made.
- `TestUnknownEmail`: `DisableUser` and `EnableUser` for an unknown email return the same error as `RevokeSessions` does today.

- [ ] **Step 2: Run the tests to make sure they fail**

Run: `go test ./internal/admin/ -run 'TestDisableUser|TestEnableUser|TestResetTOTPRefusesDisabledUser|TestUnknownEmail' -v`
Expected: FAIL, `DisableUser` is not defined.

- [ ] **Step 3: Write the code**

- `internal/admin/admin.go`:
  - `DisableUser(ctx, email)`: in one transaction, lock the user row `FOR UPDATE`. Set `disabled_at = COALESCE(disabled_at, now)`. Set `revoked_at` on all sessions of the user that are not revoked, and on all refresh tokens of the user that are not revoked. Commit and print the line of the test.
  - `EnableUser(ctx, email)`: set `disabled_at = NULL`, `failed_logins = 0`, `locked_until = NULL`. Print the line of the test.
  - `ResetTOTP`: check `disabled_at` first and return the error of the test.
- `cmd/auth-server/main.go`: add `disable-user` and `enable-user` to the name list that needs `--email` (line 150), and call the two new methods in the second switch.

- [ ] **Step 4: Run the tests to make sure they pass**

Run: `go test ./internal/admin/ ./cmd/auth-server/ -v`
Expected: PASS.

- [ ] **Step 5: Commit**

Commit with the message `Task 5: admin disable-user and enable-user`.

---

### Task 6: Metrics on a separate port

**Files:**
- Create: `internal/metrics/metrics.go`
- Modify: `internal/config/config.go:14-56`
- Modify: `internal/login/handler.go` (login counters)
- Modify: `internal/oidcstore/tokens.go` (token counters)
- Modify: `internal/server/server.go` (add `NewMetrics`)
- Modify: `cmd/auth-server/main.go:77-116`
- Test: `internal/metrics/metrics_test.go`, `internal/config/config_test.go`, `internal/login/handler_test.go`, `internal/oidcstore/tokens_test.go`, `internal/server/flow_test.go`
- Type: backend

- [ ] **Step 1: Write the failing tests**

- In `internal/metrics/metrics_test.go`:
  - `TestCounterOutput`: make a `CounterVec` with one label, call `Inc("a")` twice and `Init("b")`. Assert that `Handler()` writes the `# HELP` and `# TYPE ... counter` lines and the series `{label="a"} 2` and `{label="b"} 0`, with `Content-Type: text/plain; version=0.0.4; charset=utf-8`.
  - `TestGaugeOutput`: a `Gauge` set to 1700000000 prints `# TYPE ... gauge` and the value.
  - `TestWrongLabelCountPanics`: `Inc()` on a counter with one label panics.
- In `internal/config/config_test.go`, add `TestLoadMetricsAddr`: with no `METRICS_ADDR`, `cfg.MetricsAddr` is `:9090`. With `METRICS_ADDR=:9999`, it is `:9999`.
- In `internal/login/handler_test.go`, add `TestLoginCounters`: a wrong password increases `auth_logins_total{result="bad_credentials"}` by 1, and a correct login increases `{result="ok"}` by 1. Read the values with `Value`.
- In `internal/oidcstore/tokens_test.go`, add `TestTokenCounters`: a code exchange increases `auth_token_grants_total{grant="authorization_code",result="ok"}`. A reused refresh token increases `{grant="refresh_token",result="invalid_grant"}` and `auth_refresh_reuse_total`.
- In `internal/server/flow_test.go`, add `TestMetricsNotOnMainPort`: `GET /metrics` on the main handler does not return the metrics text (the op router answers 404). `GET /metrics` on the handler of `server.NewMetrics` returns 200 with `auth_logins_total` in the body.

- [ ] **Step 2: Run the tests to make sure they fail**

Run: `go test ./internal/metrics/ ./internal/config/ ./internal/login/ ./internal/oidcstore/ ./internal/server/ -run 'Counter|Gauge|Label|MetricsAddr|Metrics' -v`
Expected: FAIL, the package `internal/metrics` does not exist.

- [ ] **Step 3: Write the code**

- `internal/metrics/metrics.go`: copy the `CounterVec` code of `todo-grande/api/internal/httpserver/metrics.go` (the registry, `NewCounterVec`, `Init`, `Inc`, `Value`, `write`, the handler). Add `Add(n uint64, values ...string)` for the cleanup counts. Add a `Gauge` with `NewGauge(name, help)`, `Set(float64)` and `Value()`, in the same registry. Name the handler `Handler()`. Define the metrics of the server in this file:
  - `Logins = NewCounterVec("auth_logins_total", "Login attempts on the auth host, by result.", "result")`. Results: `ok`, `bad_credentials`, `locked`, `bad_code`, `disabled`, `setup_incomplete`. `Init` each one.
  - `TokenGrants = NewCounterVec("auth_token_grants_total", "Token requests, by grant type and result.", "grant", "result")`. Grants: `authorization_code`, `refresh_token`. Results: `ok`, `invalid_grant`, `error`.
  - `RefreshReuse = NewCounterVec("auth_refresh_reuse_total", "Refresh tokens used again after rotation.")`.
  - The labels use fixed values only, never a URL path or an email.
- `internal/config/config.go`: add `MetricsAddr`, read from `METRICS_ADDR` with the default `:9090`.
- `internal/login/handler.go`: increase `metrics.Logins` at each result: `bad_credentials` and `locked` in `login` and `secondFactor`, `bad_code` for a wrong code, `setup_incomplete`, `disabled` in `finish`, and `ok` in `finish` only when the user just logged in (`loggedIn`).
- `internal/oidcstore/tokens.go`: increase `metrics.TokenGrants` once for each call of `CreateAccessToken` and `CreateAccessAndRefreshTokens`. The grant is `refresh_token` when `currentRefreshToken` is set. The result is `invalid_grant` for an `*oidc.Error` of that type, `error` for other errors and `ok` else. Increase `metrics.RefreshReuse` when `Rotate` returns `auth.ErrTokenReused`, in both places that call `Rotate`.
- `internal/server/server.go`: add `NewMetrics(addr string) *http.Server`, with a mux that has only `GET /metrics` and a `ReadHeaderTimeout` of 10 seconds.
- `cmd/auth-server/main.go`: in `serve`, start the metrics server next to the main server with its own goroutine. Log `metrics listening` with the address. When one server fails, return the error. On shutdown, shut down both with the same 15-second context.

- [ ] **Step 4: Run the tests to make sure they pass**

Run: `go test ./internal/... ./cmd/... -v`
Expected: PASS.

- [ ] **Step 5: Commit**

Commit with the message `Task 6: Metrics on a separate port`.

---

### Task 7: Cleanup loop for old rows

**Files:**
- Create: `internal/cleanup/cleanup.go`
- Modify: `cmd/auth-server/main.go:77-116`
- Test: `internal/cleanup/cleanup_test.go`
- Type: backend

- [ ] **Step 1: Write the failing tests**

In `internal/cleanup/cleanup_test.go`, use `pgtest` and `authdb.Migrate`, a fixed now, and rows that the test inserts with SQL. Add:
- `TestDeletesOldAuthRequests`: an auth request that expired 2 hours ago goes. One that expired 30 minutes ago stays.
- `TestDeletesOldInvites`: an invite that expired 8 days ago goes. An invite used 8 days ago goes. An invite that expired 1 day ago stays.
- `TestKeepsSessionWithLiveRefreshToken`: an auth session that expired 40 days ago, with one refresh token that expires in 50 days. After `Run`, the session and the token stay. This is the case where a cascade delete logs the user out.
- `TestKeepsRotatedRowsOfLiveFamily`: a family with a rotated row (`revoked_at` and `replaced_by` set) and a live current row. Both rows stay, so `Rotate` still sees a reuse of the old token.
- `TestDeletesDeadFamily`: a family where every row expired more than 1 day ago goes. A family where every row is revoked and the newest `revoked_at` is more than 1 day ago goes.
- `TestDeletesDeadSession`: an auth session that is expired (or revoked) and has no refresh token left after the family delete goes, in the same `Run`.
- `TestRunCounts`: `Run` returns the counts for each table, and `metrics.CleanupDeleted` has the same values with the label `table`.
- `TestLoopStopsOnCancel`: `Loop` with a 10 ms interval returns soon after the context is canceled.

- [ ] **Step 2: Run the tests to make sure they fail**

Run: `go test ./internal/cleanup/ -v`
Expected: FAIL, the package does not exist.

- [ ] **Step 3: Write the code**

- `internal/cleanup/cleanup.go`:
  - `Run(ctx, pool, now) (Counts, error)` runs four `DELETE` statements in this order, each one alone:
    1. `auth_requests` where `expires_at < now - 1 hour`.
    2. `invites` where `expires_at < now - 7 days` or `used_at < now - 7 days`.
    3. `refresh_tokens` whose `family_id` is dead: `max(expires_at) < now - 1 day`, or every row has `revoked_at` and `max(revoked_at) < now - 1 day`.
    4. `auth_sessions` where (`expires_at < now` or `revoked_at` is set) and no row of `refresh_tokens` has this `auth_session_id`.
  - Comment the order in one line: sessions go after their token families, because of the cascade.
  - `Loop(ctx, pool, logger, interval)` waits 1 minute, then runs `Run` every `interval` (1 hour from `serve`). Each `Run` has a 30-second context timeout. After an error, it logs `cleanup failed` with the error and waits the full interval, with no fast retry. After a good run, it logs the counts at the debug level.
  - Add to `internal/metrics/metrics.go`: `CleanupRuns` (`auth_cleanup_runs_total`, label `result` with `ok` and `error`), `CleanupDeleted` (`auth_cleanup_deleted_total`, label `table`) and `CleanupLastSuccess` (gauge `auth_cleanup_last_success_timestamp_seconds`). `Loop` updates them.
- `cmd/auth-server/main.go`: in `serve`, start `cleanup.Loop(ctx, pool, logger, time.Hour)` in a goroutine after the migration. It stops with the context of `serve`.

- [ ] **Step 4: Run the tests to make sure they pass**

Run: `go test ./internal/cleanup/ ./cmd/... -v`
Expected: PASS.

- [ ] **Step 5: Commit**

Commit with the message `Task 7: Cleanup loop for old rows`.

---

### Task 8: The built-in `account` client

**Files:**
- Modify: `internal/clients/clients.go`
- Test: `internal/clients/clients_test.go`
- Type: backend

- [ ] **Step 1: Write the failing tests**

In `internal/clients/clients_test.go`, add:
- `TestAddAccountClient`: load the valid test file, call `AddAccountClient("https://auth.example.com")`. Assert that `Get("account")` returns a confidential client with the redirect URI `https://auth.example.com/account/callback`, the grant type `authorization_code` only, an empty audience, and `AuthMethodBasic`. Assert that `CheckSecret("")` is false.
- `TestAddAccountClientTwice`: a second call returns an error.
- `TestAccountIDTaken`: a client file with a client `account` makes `AddAccountClient` return an error that names the reserved ID.
- `TestAccountNotInOrigins`: after the call, `AllowedOrigin("https://auth.example.com")` is false. The page needs no CORS.

- [ ] **Step 2: Run the tests to make sure they fail**

Run: `go test ./internal/clients/ -run 'Account' -v`
Expected: FAIL, `AddAccountClient` is not defined.

- [ ] **Step 3: Write the code**

In `internal/clients/clients.go`, add the constant `AccountClientID = "account"` and `(*Registry).AddAccountClient(issuer string) error`. It makes a confidential client with a random 32-byte secret from `crypto/rand` that is not stored or printed. Nobody can use the token endpoint for this client. The sessions page reads the result of the login from the database (Task 9), not through a token.

- [ ] **Step 4: Run the tests to make sure they pass**

Run: `go test ./internal/clients/ -v`
Expected: PASS.

- [ ] **Step 5: Commit**

Commit with the message `Task 8: The built-in account client`.

---

### Task 9: The sessions page

**Files:**
- Create: `internal/login/account.go`
- Create: `internal/login/templates/account.html`
- Modify: `internal/login/session.go:72-89` (`createSession`)
- Modify: `internal/login/handler.go:121-132` (`Register`), `:144-155` (`page`)
- Modify: `internal/auth/refresh.go` (add `RevokeOtherAuthSessions`)
- Modify: `internal/server/server.go:91-98`
- Test: `internal/login/account_test.go`, `internal/auth/refresh_test.go`, `internal/server/flow_test.go`
- Type: backend

- [ ] **Step 1: Write the failing tests**

- In `internal/auth/refresh_test.go`, add `TestRevokeOtherAuthSessions`: a user with sessions S1, S2 and S3, each with a refresh token, and a user B with a session. `RevokeOtherAuthSessions(ctx, userA, S1)` revokes S2, S3 and their tokens. It keeps S1 and its token, and it keeps the session of B. It returns 2.
- In `internal/login/account_test.go`, add:
  - `TestCreateSessionKeepsUserAgent`: a login with the header `User-Agent: TestBrowser/1.0` stores it in `auth_sessions.user_agent`. A longer value is cut to 255 bytes. `started_at` equals the fixed now. A second login with the same session (`touchSession`) changes `created_at` and keeps `started_at`.
  - `TestAccountWithoutSessionStartsLogin`: `GET /account` with no session cookie answers 303 to `/authorize` with `client_id=account`, `redirect_uri=<issuer>/account/callback`, `response_type=code`, `scope=openid`, a `state` and an S256 `code_challenge`. The answer sets the cookie `account_login` with `Path=/account`, `HttpOnly` and `Max-Age=600`.
  - `TestAccountCallback`: make a done auth request of the client `account` with a code hash and the code challenge of the cookie. `GET /account/callback?code=...&state=...` with the cookie answers 303 to `/account`. It deletes the auth request and clears the cookie.
  - `TestAccountCallbackBadState`: a wrong state, a missing cookie, a wrong verifier or a code of another client each give status 400 with `msgRequestInvalid`. Each keeps the auth request row.
  - `TestAccountListsSessions`: a user with the current session and one other session that has refresh tokens of `money-tracker` and `todo-grande`. The page shows both sessions, the two app names, the user agent, the start date and the last use. The last use is the newest of `last_seen_at` and the `last_used_at` of the live tokens. The current session has the text `This browser` and no `End` button. The page has an `End all other sessions` button.
  - `TestAccountHidesDeadSessions`: a revoked session and an expired session with no live token are not on the page. An expired session with a live refresh token is on the page.
  - `TestAccountEndSession`: `POST /account/sessions/end` with the ID of the other session revokes it and its tokens and answers 303 to `/account`. The ID of a session of another user gives 404 and changes nothing. The ID of the current session gives 400.
  - `TestAccountEndOthers`: `POST /account/sessions/end-others` revokes all other sessions of the user and answers 303 to `/account`.
  - `TestAccountPostNeedsOrigin`: both POST routes without the issuer `Origin` give 403.
- In `internal/server/flow_test.go`, add `TestAccountFlow`: with no cookie, `GET /account` leads through `/authorize` and the login pages to `/account/callback`, then to `/account`, which shows the list with status 200 and the CSP header of Task 3.

- [ ] **Step 2: Run the tests to make sure they fail**

Run: `go test ./internal/auth/ ./internal/login/ ./internal/server/ -run 'RevokeOtherAuthSessions|Account|UserAgent' -v`
Expected: FAIL, the account routes do not exist.

- [ ] **Step 3: Write the code**

- `internal/login/session.go`: `createSession` takes the request and stores `r.UserAgent()`, cut to 255 bytes, in `user_agent`, and `now` in `started_at`. `touchSession` does not change `started_at`.
- `internal/auth/refresh.go`: add `RevokeOtherAuthSessions(ctx, userID, keepID string) (int64, error)`. It uses the existing `revoke` helper, so it takes the user lock. It sets `revoked_at` on the other sessions of the user and on their refresh tokens, and returns the count of sessions.
- `internal/login/account.go`:
  - `GET /account`: with no valid session, make a random state and a PKCE verifier. Set the cookie `account_login` to `<state>.<verifier>` (`Path=/account`, `Max-Age=600`, `HttpOnly`, `Secure` from `COOKIE_SECURE`, `SameSite=Lax`). Redirect 303 to `/authorize` with the parameters of the test. With a valid session, read the list and render `account.html`.
  - The list query: the sessions of the user where `revoked_at` is null and (`expires_at > now` or a refresh token of the session is live). For each one, read `user_agent`, `started_at`, the last use and the sorted list of `client_id` of the live tokens.
  - `GET /account/callback`: read and clear the cookie. Compare the state in constant time. In one statement, delete the auth request where `code_hash` is the SHA-256 of the code, `client_id` is `account`, `done` is true and it has not expired, and return `code_challenge`. Check that the S256 of the verifier equals it. On success, redirect 303 to `/account`. The `auth_session` cookie is already set by `finish`. Every failure renders `msgRequestInvalid` with status 400.
  - `POST /account/sessions/end` (field `session_id`) and `POST /account/sessions/end-others` go through `h.post`, so the Origin check and the rate limit apply. They need a valid session. Check that the session to end belongs to the user: a session of another user gives 404, the current session gives 400. Then call `RevokeAuthSession` or `RevokeOtherAuthSessions` and redirect 303 to `/account`.
  - The handler needs a `Refresh *auth.RefreshStore` field. `Deps.Refresh` exists today but `New` does not keep it.
- `internal/login/templates/account.html`: use `{{template "style"}}` like the other pages. Show a table with the columns Apps, Device, Started and Last used. Each row of another session has a form with an `End` button. Below the table, show a form with the `End all other sessions` button. Show dates as `2006-01-02 15:04` UTC. Add the fields the page needs to `page`.
- `internal/server/server.go`: call `registry.AddAccountClient(cfg.Issuer)` after `clients.Load`. Add `/account` and `/account/` to the list of paths that go to `loginMux`, so `SecurityHeaders` also covers them.

- [ ] **Step 4: Run the tests to make sure they pass**

Run: `go test ./... -v`
Expected: PASS.

- [ ] **Step 5: Commit**

Commit with the message `Task 9: The sessions page`.

---

### Task 10: README

**Files:**
- Modify: `README.md`
- Type: backend

- [ ] **Step 1: Write the changes**

In `README.md`:
- Add `admin disable-user --email <email>` and `admin enable-user --email <email>` to the list of admin commands, each with one sentence about the effect from the Decisions section.
- Add a short section `Forgotten password`: run `admin reset-totp --email <email>` and send the printed link to the user. The user sets a new password and a new TOTP, and all sessions end.
- Add a short section `Sessions page`: `https://auth.kyosifov.com/account` lists the sessions of the user and ends one or all other sessions.
- Add `METRICS_ADDR` (default `:9090`) to the environment table, and a list of the metric names of Tasks 6 and 7.

- [ ] **Step 2: Check the text**

Run: `grep -n "disable-user\|enable-user\|reset-totp\|/account\|METRICS_ADDR\|auth_cleanup_last_success_timestamp_seconds" README.md`
Expected: at least one hit for each name.

- [ ] **Step 3: Commit**

Commit with the message `Task 10: README`.

---

### Task 11: Metrics port, scrape and alerts in home-infrastructure

**Files:**
- Modify: `home-infrastructure/k8s/auth/server.yaml:52-54` (container ports), `:132-135` (Service ports)
- Modify: `home-infrastructure/k8s/auth/network-policy.yaml:50-83` (`server` policy)
- Create: `home-infrastructure/k8s/prometheus/servicemonitors/auth-server.yaml`
- Modify: `home-infrastructure/k8s/prometheus/alerts.yaml:95-103` (after `AuthServerDown`)
- Type: backend

- [ ] **Step 1: Add the port**

In `k8s/auth/server.yaml`, add the container port `metrics` (9090) next to `http`. Add the Service port `metrics` (9090, target `metrics`). Do not change `k8s/auth/httproute.yaml`: it sends traffic to Service port 8080 only, so 9090 stays in the cluster.

- [ ] **Step 2: Let Prometheus in**

In `k8s/auth/network-policy.yaml`, add a second ingress item to the `server` policy, from the namespace `prometheus` to port 9090. Copy the comment style of `k8s/todo-grande/network-policy.yaml:104-111`: `# Prometheus scrapes /metrics (prometheus/servicemonitors/auth-server.yaml).`

- [ ] **Step 3: Add the ServiceMonitor**

Create `k8s/prometheus/servicemonitors/auth-server.yaml`, a copy of `todo-grande-api.yaml` with the name `auth-server`, the namespace `auth`, the selector `app: auth-server`, the namespace selector `auth` and the endpoint port `metrics`. Change the top comment to name the `metrics` port and the 9090 rule. The `auth` namespace already has the label `scraper: prometheus`.

- [ ] **Step 4: Add the alerts**

In `k8s/prometheus/alerts.yaml`, after `AuthServerDown`, add:
- `AuthCleanupStale`: expression `time() - auth_cleanup_last_success_timestamp_seconds{namespace="auth"} > 3 * 3600`, `for: 15m`, severity `warning`. The description: `The cleanup of auth-server has not finished for 3 hours. Old auth requests, sessions and refresh tokens are not deleted. Read the "cleanup failed" log lines of deploy/auth-server in the auth namespace.` The summary: `auth-server cleanup is stale`.
- `AuthRefreshTokenReuse`: expression `increase(auth_refresh_reuse_total{namespace="auth"}[1h]) > 0`, `for: 0m`, severity `warning`. The description: `A refresh token was used again after its rotation, and auth-server ended its session. This can be a stolen token. Find the user in the logs of deploy/auth-server and run admin revoke-sessions if needed.` The summary: `auth-server saw a refresh token reuse`.

- [ ] **Step 5: Lint**

Run: `yamllint -c .yamllint k8s/auth k8s/prometheus/servicemonitors/auth-server.yaml k8s/prometheus/alerts.yaml`
Expected: no errors. The `document-start` warnings are the same as in the existing manifests.

- [ ] **Step 6: Commit**

In `home-infrastructure`, commit with the message `Task 11: auth-server metrics port, scrape and alerts`.

---

## After the plan

These steps need the cluster, so the user does them:
1. Release the image with these changes and set its tag in `k8s/auth/server.yaml`.
2. Run `./deploy.sh auth upgrade` and `./deploy.sh prometheus upgrade`.
3. Check that the target `auth-server` is up in Prometheus, and that `https://auth.kyosifov.com/metrics` does not return the metrics.
4. Open `https://auth.kyosifov.com/account` and check the list.
