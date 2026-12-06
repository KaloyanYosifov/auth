package syncupload_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/KaloyanYosifov/go-shares/auth"
	"github.com/KaloyanYosifov/go-shares/syncupload"
)

// schemaVersion is the upload schema version of the test app.
const schemaVersion = 2

// uploadEnv is the upload route behind RequireUser, as an app mounts it.
type uploadEnv struct {
	handler http.Handler
	tokens  *auth.Tokens
}

func newUploadEnv(t *testing.T, pool *pgxpool.Pool) *uploadEnv {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cfg := auth.Config{
		Issuer:            "https://test.example.com",
		Audiences:         auth.Audiences{API: "t-api", Sync: "t-sync", MFA: "t-mfa"},
		TOTPIssuer:        "Test",
		RefreshCookieName: "t_refresh",
		CSRFValue:         "test",
	}
	tokens := auth.NewTokens(key, cfg.Issuer, cfg.Audiences)
	h := auth.NewHandlers(auth.Deps{Pool: pool, Tokens: tokens, Config: cfg})
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	return &uploadEnv{
		handler: h.RequireUser(syncupload.NewUploadHandler(pool, logger, testRegistry(),
			syncupload.HandlerConfig{MinSchemaVersion: schemaVersion})),
		tokens: tokens,
	}
}

func (e *uploadEnv) post(t *testing.T, userID, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/api/sync/upload", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	if userID != "" {
		tok, err := e.tokens.IssueAccessToken(userID, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	rec := httptest.NewRecorder()
	e.handler.ServeHTTP(rec, req)
	return rec
}

func wantError(t *testing.T, rec *httptest.ResponseRecorder, status int, code string) {
	t.Helper()
	if rec.Code != status {
		t.Fatalf("status = %d, want %d, body %s", rec.Code, status, rec.Body)
	}
	var body struct {
		Error string `json:"error"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("body %q: %v", rec.Body, err)
	}
	if body.Error != code {
		t.Fatalf("error = %q, want %q", body.Error, code)
	}
}

func noteJSON(userID, body string) string {
	return fmt.Sprintf(`{"user_id":%q,"body":%q}`, userID, body)
}

func TestUploadBatch(t *testing.T) {
	pool := startPostgres(t)
	env := newUploadEnv(t, pool)
	a := seedUser(t, pool, "owner@example.com")
	id0, id1, id2 := newID(t, pool), newID(t, pool), newID(t, pool)

	body := fmt.Sprintf(`{"schema_version":%d,"ops":[
		{"op":"PUT","table":"notes","id":%q,"data":%s},
		{"op":"PUT","table":"notes","id":%q,"data":{"user_id":%q}},
		{"op":"PUT","table":"notes","id":%q,"data":%s}]}`,
		schemaVersion, id0, noteJSON(a, "one"), id1, a, id2, noteJSON(a, "two"))
	rec := env.post(t, a, body)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body %s", rec.Code, rec.Body)
	}
	var resp struct {
		Rejected []struct {
			Index   int    `json:"index"`
			Code    string `json:"code"`
			Message string `json:"message"`
		} `json:"rejected"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if len(resp.Rejected) != 1 || resp.Rejected[0].Index != 1 ||
		resp.Rejected[0].Code != "invalid_record" || resp.Rejected[0].Message == "" {
		t.Fatalf("rejected = %+v, want one invalid_record at index 1", resp.Rejected)
	}

	ctx := context.Background()
	for id, want := range map[string]string{id0: "one", id2: "two"} {
		var got string
		err := pool.QueryRow(ctx, `SELECT body FROM notes WHERE id = $1`, id).Scan(&got)
		if err != nil {
			t.Fatalf("note %s: %v", id, err)
		}
		if got != want {
			t.Fatalf("body = %q, want %q", got, want)
		}
	}
	var n int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM notes WHERE id = $1`, id1).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Fatal("rejected op 1 was written")
	}
}

func TestUploadOldSchema(t *testing.T) {
	env := newUploadEnv(t, nil)
	body := fmt.Sprintf(`{"schema_version":%d,"ops":[{"op":"DELETE","table":"notes","id":"0f0e1c39-6a43-4c39-9d5b-5f4f1f0a2a11"}]}`,
		schemaVersion-1)
	wantError(t, env.post(t, "0f0e1c39-6a43-4c39-9d5b-5f4f1f0a2a10", body), http.StatusUpgradeRequired, "upgrade_required")
}

func TestUploadMalformed(t *testing.T) {
	env := newUploadEnv(t, nil)
	user := "0f0e1c39-6a43-4c39-9d5b-5f4f1f0a2a10"
	for name, body := range map[string]string{
		"not_json":     `{"schema_version":`,
		"no_ops":       fmt.Sprintf(`{"schema_version":%d,"ops":[]}`, schemaVersion),
		"bad_op":       fmt.Sprintf(`{"schema_version":%d,"ops":[{"op":"MERGE","table":"notes","id":"0f0e1c39-6a43-4c39-9d5b-5f4f1f0a2a11"}]}`, schemaVersion),
		"bad_table":    fmt.Sprintf(`{"schema_version":%d,"ops":[{"op":"DELETE","table":"users","id":"0f0e1c39-6a43-4c39-9d5b-5f4f1f0a2a11"}]}`, schemaVersion),
		"server_table": fmt.Sprintf(`{"schema_version":%d,"ops":[{"op":"PUT","table":"instruments","id":"0f0e1c39-6a43-4c39-9d5b-5f4f1f0a2a11","data":{}}]}`, schemaVersion),
		"no_version":   `{"ops":[{"op":"DELETE","table":"notes","id":"0f0e1c39-6a43-4c39-9d5b-5f4f1f0a2a11"}]}`,
		"bad_id":       fmt.Sprintf(`{"schema_version":%d,"ops":[{"op":"DELETE","table":"notes","id":"not-a-uuid"}]}`, schemaVersion),
		"braced_id":    fmt.Sprintf(`{"schema_version":%d,"ops":[{"op":"DELETE","table":"notes","id":"{0f0e1c39-6a43-4c39-9d5b-5f4f1f0a2a11}"}]}`, schemaVersion),
	} {
		t.Run(name, func(t *testing.T) {
			wantError(t, env.post(t, user, body), http.StatusBadRequest, "invalid_request")
		})
	}
}

func TestUploadTooLarge(t *testing.T) {
	env := newUploadEnv(t, nil)
	body := fmt.Sprintf(`{"schema_version":%d,"pad":%q,"ops":[]}`, schemaVersion, strings.Repeat("a", 2<<20))
	wantError(t, env.post(t, "0f0e1c39-6a43-4c39-9d5b-5f4f1f0a2a10", body), http.StatusRequestEntityTooLarge, "too_large")
}

func TestNewUploadHandlerRejectsBadScope(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	for name, scope := range map[string]syncupload.Scope{
		"no_scope":        nil,
		"empty_owner":     syncupload.OwnerScope(""),
		"custom_no_where": syncupload.CustomScope{},
	} {
		t.Run(name, func(t *testing.T) {
			defer func() {
				if recover() == nil {
					t.Fatal("NewUploadHandler did not panic")
				}
			}()
			reg := syncupload.Registry{Tables: map[string]syncupload.Table{
				"notes": {Columns: []string{"body"}, Scope: scope},
			}}
			syncupload.NewUploadHandler(nil, logger, reg, syncupload.HandlerConfig{})
		})
	}
}

func TestUploadUnauthorized(t *testing.T) {
	env := newUploadEnv(t, nil)
	body := fmt.Sprintf(`{"schema_version":%d,"ops":[{"op":"DELETE","table":"notes","id":"0f0e1c39-6a43-4c39-9d5b-5f4f1f0a2a11"}]}`, schemaVersion)
	wantError(t, env.post(t, "", body), http.StatusUnauthorized, "unauthorized")
}

func TestUploadDatabaseDown(t *testing.T) {
	ctx := context.Background()
	cfg, err := pgxpool.ParseConfig("postgres://nobody@127.0.0.1:1/none?sslmode=disable&connect_timeout=1")
	if err != nil {
		t.Fatal(err)
	}
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	env := newUploadEnv(t, pool)
	body := fmt.Sprintf(`{"schema_version":%d,"ops":[{"op":"DELETE","table":"notes","id":"0f0e1c39-6a43-4c39-9d5b-5f4f1f0a2a11"}]}`, schemaVersion)
	wantError(t, env.post(t, "0f0e1c39-6a43-4c39-9d5b-5f4f1f0a2a10", body), http.StatusServiceUnavailable, "unavailable")
}
