package syncupload

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/KaloyanYosifov/auth/authverify"
)

// HandlerConfig configures the upload handler.
type HandlerConfig struct {
	// MinSchemaVersion is the oldest schema_version that the server accepts.
	// An older client gets 426 upgrade_required.
	MinSchemaVersion int
	// ValidateUpload checks the raw body, for example with a JSON schema. A
	// failure gives 400 invalid_request. It can be nil.
	ValidateUpload func(raw []byte) error
	// MaxBodyBytes limits the size of the body. A larger body gives 413
	// too_large. Zero means DefaultMaxBodyBytes.
	MaxBodyBytes int64
}

// DefaultMaxBodyBytes is the body limit when HandlerConfig.MaxBodyBytes is 0.
const DefaultMaxBodyBytes = 1 << 20

type rejection struct {
	Index   int    `json:"index"`
	Code    string `json:"code"`
	Message string `json:"message"`
}

// NewUploadHandler serves POST /api/sync/upload. Wrap it in
// authverify.Verifier.RequireUser, because it reads the user from authverify.UserID.
// The whole batch runs in one transaction. A rejected op does not stop the
// batch. A server fault rolls back the batch and gives 503, so that the
// client sends the whole batch again. It panics for a table without a valid
// scope, because each batch would fail with 503 and the client would retry it
// forever.
func NewUploadHandler(pool *pgxpool.Pool, logger *slog.Logger, reg Registry, cfg HandlerConfig) http.Handler {
	for name, t := range reg.Tables {
		if t.Name == "" {
			t.Name = name
		}
		if err := checkScopeConfig(t); err != nil {
			panic("syncupload: " + err.Error())
		}
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		userID := authverify.UserID(r.Context())
		if userID == "" {
			writeError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		limit := cfg.MaxBodyBytes
		if limit <= 0 {
			limit = DefaultMaxBodyBytes
		}
		ops, status, code := decodeUpload(http.MaxBytesReader(w, r.Body, limit), reg, cfg)
		if status != 0 {
			writeError(w, status, code)
			return
		}

		ctx := r.Context()
		tx, err := pool.Begin(ctx)
		if err != nil {
			logger.Error("upload: begin", "user_id", userID, "err", err)
			writeError(w, http.StatusServiceUnavailable, "unavailable")
			return
		}
		defer func() { _ = tx.Rollback(ctx) }()

		rejected := []rejection{}
		var applied, ignored int
		for i, op := range ops {
			res, err := ApplyOp(ctx, tx, reg, userID, op)
			if err != nil {
				logger.Error("upload: apply", "user_id", userID, "index", i, "err", err)
				writeError(w, http.StatusServiceUnavailable, "unavailable")
				return
			}
			switch res.Status {
			case Applied:
				applied++
			case Ignored:
				ignored++
			case Rejected:
				rejected = append(rejected, rejection{Index: i, Code: res.Code, Message: res.Message})
			}
		}
		if err := tx.Commit(ctx); err != nil {
			logger.Error("upload: commit", "user_id", userID, "err", err)
			writeError(w, http.StatusServiceUnavailable, "unavailable")
			return
		}
		logger.Info("upload",
			"user_id", userID,
			"ops", len(ops),
			"applied", applied,
			"ignored", ignored,
			"rejected", len(rejected),
		)
		writeJSON(w, http.StatusOK, map[string]any{"rejected": rejected})
	})
}

// decodeUpload reads and checks the body. A status other than 0 is the
// error answer. Numbers stay json.Number, so that large integers keep
// their exact value.
func decodeUpload(body io.Reader, reg Registry, cfg HandlerConfig) ([]Op, int, string) {
	raw, err := io.ReadAll(body)
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			return nil, http.StatusRequestEntityTooLarge, "too_large"
		}
		return nil, http.StatusBadRequest, "invalid_request"
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var doc any
	if err := dec.Decode(&doc); err != nil || dec.More() {
		return nil, http.StatusBadRequest, "invalid_request"
	}

	// The version check comes before the app check, because an old
	// client can send a body that the current schema does not accept.
	obj, ok := doc.(map[string]any)
	if !ok {
		return nil, http.StatusBadRequest, "invalid_request"
	}
	n, ok := obj["schema_version"].(json.Number)
	if !ok {
		return nil, http.StatusBadRequest, "invalid_request"
	}
	version, err := n.Int64()
	if err != nil {
		return nil, http.StatusBadRequest, "invalid_request"
	}
	if version < int64(cfg.MinSchemaVersion) {
		return nil, http.StatusUpgradeRequired, "upgrade_required"
	}
	if cfg.ValidateUpload != nil {
		if err := cfg.ValidateUpload(raw); err != nil {
			return nil, http.StatusBadRequest, "invalid_request"
		}
	}

	// The shape checks below keep a body without an app check from
	// reaching ApplyOp with a wrong type.
	items, ok := obj["ops"].([]any)
	if !ok || len(items) == 0 {
		return nil, http.StatusBadRequest, "invalid_request"
	}
	ops := make([]Op, len(items))
	for i, item := range items {
		m, ok := item.(map[string]any)
		if !ok {
			return nil, http.StatusBadRequest, "invalid_request"
		}
		kind, _ := m["op"].(string)
		table, _ := m["table"].(string)
		id, _ := m["id"].(string)
		if kind != OpPut && kind != OpPatch && kind != OpDelete {
			return nil, http.StatusBadRequest, "invalid_request"
		}
		if _, ok := reg.Tables[table]; !ok || !isUUID(id) {
			return nil, http.StatusBadRequest, "invalid_request"
		}
		ops[i] = Op{Op: kind, Table: table, ID: id}
		switch d := m["data"].(type) {
		case nil:
		case map[string]any:
			ops[i].Data = d
		default:
			return nil, http.StatusBadRequest, "invalid_request"
		}
	}
	return ops, 0, ""
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, code string) {
	writeJSON(w, status, map[string]string{"error": code})
}

// isUUID reports whether id is a UUID in the 36-character form, so that a
// bad id gives 400 and not a database error that the client retries.
func isUUID(id string) bool {
	if len(id) != 36 {
		return false
	}
	_, err := uuid.Parse(id)
	return err == nil
}
