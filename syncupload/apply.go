package syncupload

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// Status is the outcome of one upload op.
type Status int

const (
	// Applied means the op changed the database.
	Applied Status = iota
	// Ignored means the op targets a deleted record. The client drops it.
	Ignored
	// Rejected means the op can never succeed. Code and Message say why.
	Rejected
)

// Result is the outcome of ApplyOp. Code and Message are set only for Rejected.
type Result struct {
	Status  Status
	Code    string
	Message string
}

func reject(code, msg string) Result {
	return Result{Status: Rejected, Code: code, Message: msg}
}

// ApplyOp validates one upload op and applies it for userID inside tx.
// The op runs in a savepoint: if the result is Rejected or the error is not
// nil, tx is still usable and the op left no changes. An error means a
// failure that is not the fault of the op (for example a lost connection).
func ApplyOp(ctx context.Context, tx pgx.Tx, reg Registry, userID string, op Op) (Result, error) {
	t, ok := reg.Tables[op.Table]
	if !ok {
		return reject("unknown_table", fmt.Sprintf("table %q is not synced", op.Table)), nil
	}
	if t.Name == "" {
		t.Name = op.Table
	}
	if err := checkScopeConfig(t); err != nil {
		return Result{}, err
	}

	sp, err := tx.Begin(ctx)
	if err != nil {
		return Result{}, fmt.Errorf("savepoint: %w", err)
	}
	res, keep, err := applyOp(ctx, sp, reg, t, userID, op)
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) {
			if r, ok := mapPgError(reg, t.Name, pgErr); ok {
				res, err = r, nil
			}
		}
	}
	// A DELETE of another batch can commit while this op waits for the row
	// lock. The write then sees no row and inserts it again (PUT) or does not
	// find it (PATCH). The tombstone is visible now, and delete wins.
	if err == nil && !keep && op.Op != OpDelete && (res.Status == Applied || res.Code == "not_found") {
		var deleted bool
		deleted, err = tombstoned(ctx, sp, t.Name, op.ID)
		if deleted {
			res = Result{Status: Ignored}
		}
	}
	if err != nil || (res.Status != Applied && !keep) {
		if rbErr := sp.Rollback(ctx); rbErr != nil && err == nil {
			err = fmt.Errorf("rollback savepoint: %w", rbErr)
		}
		if err != nil {
			return Result{}, err
		}
		return res, nil
	}
	if err := sp.Commit(ctx); err != nil {
		return Result{}, fmt.Errorf("release savepoint: %w", err)
	}
	return res, nil
}

func checkScopeConfig(t Table) error {
	switch s := t.Scope.(type) {
	case ownerScope:
		if s.column == "" {
			return fmt.Errorf("table %s: owner scope has no column", t.Name)
		}
	case CustomScope:
		if s.Where == nil {
			return fmt.Errorf("table %s: custom scope has no Where", t.Name)
		}
	default:
		return fmt.Errorf("table %s has no scope", t.Name)
	}
	return nil
}

// mapPgError turns a constraint error into a rejection. The rules of the app
// come first.
func mapPgError(reg Registry, table string, e *pgconn.PgError) (Result, bool) {
	if reg.Rules != nil {
		if r := reg.Rules.MapPgError(table, e); r != nil {
			return *r, true
		}
	}
	switch {
	case e.Code == "23503":
		return reject("invalid_reference", "a referenced record does not exist"), true
	case strings.HasPrefix(e.Code, "22") || strings.HasPrefix(e.Code, "23"):
		return reject("invalid_record", e.Message), true
	}
	return Result{}, false
}

// applyOp applies op. keep is true when the rules accepted the op without a
// write: the savepoint then keeps the work of the rules.
func applyOp(ctx context.Context, tx pgx.Tx, reg Registry, t Table, userID string, op Op) (res Result, keep bool, err error) {
	switch t.Mode {
	case PatchOnly:
		if op.Op != OpPatch {
			return reject("not_allowed", t.Name+" accepts only PATCH"), false, nil
		}
	case PutOnly:
		if op.Op != OpPut {
			return reject("not_allowed", t.Name+" accepts only PUT"), false, nil
		}
	}
	if op.Op == OpDelete {
		if r, err := authorize(ctx, tx, t, userID, op); err != nil || r != nil {
			return deref(r), false, err
		}
		if r, keep, err := checkRules(ctx, tx, reg, userID, op); err != nil || r != nil {
			return deref(r), keep, err
		}
		res, err := applyDelete(ctx, tx, t, userID, op.ID)
		return res, false, err
	}

	deleted, err := tombstoned(ctx, tx, t.Name, op.ID)
	if err != nil {
		return Result{}, false, err
	}
	if deleted {
		return Result{Status: Ignored}, false, nil
	}

	data := maps.Clone(op.Data)
	if data == nil {
		data = map[string]any{}
	}
	switch op.Op {
	case OpPut:
		data["id"] = op.ID
		if reg.Validator != nil {
			err = reg.Validator.ValidatePut(t.Name, data)
		}
	case OpPatch:
		if reg.Validator != nil {
			err = reg.Validator.ValidatePatch(t.Name, data)
		}
	default:
		return reject("invalid_record", fmt.Sprintf("unknown op %q", op.Op)), false, nil
	}
	if err != nil {
		return reject("invalid_record", err.Error()), false, nil
	}
	DropReadOnly(data)
	op.Data = data
	if owner, ok := t.Scope.(ownerScope); ok {
		if v, ok := data[owner.column]; ok {
			if s, _ := v.(string); !strings.EqualFold(s, userID) {
				return reject("forbidden", owner.column+" does not match the logged in user"), false, nil
			}
			delete(data, owner.column)
		}
	}
	if r, err := authorize(ctx, tx, t, userID, op); err != nil || r != nil {
		return deref(r), false, err
	}
	if r, keep, err := checkRules(ctx, tx, reg, userID, op); err != nil || r != nil {
		return deref(r), keep, err
	}

	// Only whitelisted column names reach the SQL text. The validator can
	// already reject other properties, so this is a second guard.
	var set []string
	for _, c := range slices.Sorted(maps.Keys(data)) {
		if !slices.Contains(t.Columns, c) {
			return reject("invalid_record", fmt.Sprintf("unknown field %q", c)), false, nil
		}
		set = append(set, c)
	}
	payload, err := json.Marshal(data)
	if err != nil {
		return reject("invalid_record", err.Error()), false, nil
	}

	if op.Op == OpPut {
		res, err := put(ctx, tx, t, userID, op.ID, set, payload)
		return res, false, err
	}
	res, err = patch(ctx, tx, t, userID, op.ID, set, payload)
	return res, false, err
}

func deref(r *Result) Result {
	if r == nil {
		return Result{}
	}
	return *r
}

// authorize runs the Authorize check of a custom scope with the stored row.
// The row lock makes the check and the write see the same row.
func authorize(ctx context.Context, tx pgx.Tx, t Table, userID string, op Op) (*Result, error) {
	cs, ok := t.Scope.(CustomScope)
	if !ok || cs.Authorize == nil {
		return nil, nil
	}
	var current map[string]any
	err := tx.QueryRow(ctx, fmt.Sprintf(`SELECT to_jsonb(t) FROM %s AS t WHERE id = $1 FOR UPDATE`,
		pgx.Identifier{t.Name}.Sanitize()), op.ID).Scan(&current)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return nil, fmt.Errorf("load %s: %w", t.Name, err)
	}
	return cs.Authorize(ctx, tx, userID, op, current), nil
}

// checkRules runs the Check of the app rules. keep is true when the rules
// accepted the op without a write.
func checkRules(ctx context.Context, tx pgx.Tx, reg Registry, userID string, op Op) (r *Result, keep bool, err error) {
	if reg.Rules == nil {
		return nil, false, nil
	}
	r, err = reg.Rules.Check(ctx, tx, userID, op)
	if err != nil {
		return nil, false, fmt.Errorf("rules check: %w", err)
	}
	if r == nil || r.Status == Rejected {
		return r, false, nil
	}
	return r, true, nil
}

// scopeWhere returns the SQL condition of the scope for the quoted table alias.
func scopeWhere(s Scope, alias, userParam string) string {
	switch s := s.(type) {
	case ownerScope:
		return alias + "." + pgx.Identifier{s.column}.Sanitize() + " = " + userParam
	case CustomScope:
		return s.Where(alias, userParam)
	}
	panic("syncupload: unknown scope")
}

func tombstoned(ctx context.Context, tx pgx.Tx, table, id string) (bool, error) {
	var deleted bool
	err := tx.QueryRow(ctx,
		`SELECT EXISTS (SELECT 1 FROM deleted_records WHERE table_name = $1 AND id = $2)`,
		table, id).Scan(&deleted)
	if err != nil {
		return false, fmt.Errorf("check tombstone: %w", err)
	}
	return deleted, nil
}

func put(ctx context.Context, tx pgx.Tx, tbl Table, userID, id string, set []string, payload []byte) (Result, error) {
	t := pgx.Identifier{tbl.Name}.Sanitize()
	insertCols := []string{"id"}
	selectCols := []string{"$2::uuid"}
	args := []any{string(payload), id}
	owner, isOwner := tbl.Scope.(ownerScope)
	if isOwner {
		insertCols = append(insertCols, pgx.Identifier{owner.column}.Sanitize())
		selectCols = append(selectCols, "$3::uuid")
	}
	updates := make([]string, 0, len(set)+1)
	for _, c := range set {
		q := pgx.Identifier{c}.Sanitize()
		insertCols = append(insertCols, q)
		selectCols = append(selectCols, "r."+q)
		updates = append(updates, q+" = EXCLUDED."+q)
	}
	updates = append(updates, "updated_at = now()")
	conflict := fmt.Sprintf("DO UPDATE SET %s WHERE %s", strings.Join(updates, ", "), scopeWhere(tbl.Scope, t, "$3::uuid"))
	if tbl.KeepExistingOnPut {
		conflict = "DO NOTHING"
	}
	// $3 is the user ID. Postgres rejects a parameter that the SQL does not use.
	if isOwner || !tbl.KeepExistingOnPut {
		args = append(args, userID)
	}
	sql := fmt.Sprintf(
		`INSERT INTO %[1]s (%[2]s)
		 SELECT %[3]s FROM jsonb_populate_record(NULL::%[1]s, $1::jsonb) AS r
		 ON CONFLICT (id) %[4]s
		 RETURNING id`,
		t, strings.Join(insertCols, ", "), strings.Join(selectCols, ", "), conflict)

	var got string
	err := tx.QueryRow(ctx, sql, args...).Scan(&got)
	if errors.Is(err, pgx.ErrNoRows) {
		if tbl.KeepExistingOnPut {
			var own bool
			err := tx.QueryRow(ctx, fmt.Sprintf(`SELECT EXISTS (SELECT 1 FROM %s WHERE id = $1 AND %s)`,
				t, scopeWhere(tbl.Scope, t, "$2::uuid")), id, userID).
				Scan(&own)
			if err != nil {
				return Result{}, fmt.Errorf("check owner: %w", err)
			}
			if own {
				return Result{Status: Applied}, nil
			}
		}
		return reject("forbidden", "the record belongs to another user"), nil
	}
	if err != nil {
		return Result{}, fmt.Errorf("put %s: %w", tbl.Name, err)
	}
	return Result{Status: Applied}, nil
}

func patch(ctx context.Context, tx pgx.Tx, tbl Table, userID, id string, set []string, payload []byte) (Result, error) {
	t := pgx.Identifier{tbl.Name}.Sanitize()
	updates := make([]string, 0, len(set)+1)
	for _, c := range set {
		q := pgx.Identifier{c}.Sanitize()
		updates = append(updates, q+" = r."+q)
	}
	updates = append(updates, "updated_at = now()")
	sql := fmt.Sprintf(
		`UPDATE %[1]s SET %[2]s
		 FROM jsonb_populate_record(NULL::%[1]s, $1::jsonb) AS r
		 WHERE %[1]s.id = $2 AND %[3]s
		 RETURNING %[1]s.id`,
		t, strings.Join(updates, ", "), scopeWhere(tbl.Scope, t, "$3::uuid"))

	var got string
	err := tx.QueryRow(ctx, sql, string(payload), id, userID).Scan(&got)
	if errors.Is(err, pgx.ErrNoRows) {
		return rejectPatchTarget(ctx, tx, tbl.Name, id)
	}
	if err != nil {
		return Result{}, fmt.Errorf("patch %s: %w", tbl.Name, err)
	}
	return Result{Status: Applied}, nil
}

// rejectPatchTarget rejects a PATCH whose record the user does not have. Like PUT and
// DELETE, a record of another user is forbidden. A record that does not exist is not_found.
func rejectPatchTarget(ctx context.Context, tx pgx.Tx, table, id string) (Result, error) {
	var other bool
	err := tx.QueryRow(ctx, fmt.Sprintf(`SELECT EXISTS (SELECT 1 FROM %s WHERE id = $1)`, pgx.Identifier{table}.Sanitize()), id).
		Scan(&other)
	if err != nil {
		return Result{}, fmt.Errorf("check owner: %w", err)
	}
	if other {
		return reject("forbidden", "the record belongs to another user"), nil
	}
	return reject("not_found", "the record does not exist"), nil
}

func applyDelete(ctx context.Context, tx pgx.Tx, tbl Table, userID, id string) (Result, error) {
	t := pgx.Identifier{tbl.Name}.Sanitize()
	tag, err := tx.Exec(ctx, fmt.Sprintf(`DELETE FROM %s WHERE id = $1 AND %s`, t, scopeWhere(tbl.Scope, t, "$2::uuid")), id, userID)
	if err != nil {
		return Result{}, fmt.Errorf("delete %s: %w", tbl.Name, err)
	}
	if tag.RowsAffected() == 0 {
		var other bool
		err := tx.QueryRow(ctx, fmt.Sprintf(`SELECT EXISTS (SELECT 1 FROM %s WHERE id = $1)`, t), id).Scan(&other)
		if err != nil {
			return Result{}, fmt.Errorf("check owner: %w", err)
		}
		if other {
			return reject("forbidden", "the record belongs to another user"), nil
		}
		return Result{Status: Ignored}, nil
	}
	_, err = tx.Exec(ctx,
		`INSERT INTO deleted_records (table_name, id, user_id) VALUES ($1, $2, $3)
		 ON CONFLICT (table_name, id) DO NOTHING`, tbl.Name, id, userID)
	if err != nil {
		return Result{}, fmt.Errorf("insert tombstone: %w", err)
	}
	return Result{Status: Applied}, nil
}
