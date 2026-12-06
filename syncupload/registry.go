// Package syncupload validates and applies the PowerSync upload queue. The app
// describes its synced tables in a Registry.
package syncupload

import (
	"context"
	"reflect"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// Op is one op of an upload batch.
type Op struct {
	Op    string         `json:"op"`
	Table string         `json:"table"`
	ID    string         `json:"id"`
	Data  map[string]any `json:"data,omitempty"`
}

// The values of Op.Op.
const (
	OpPut    = "PUT"
	OpPatch  = "PATCH"
	OpDelete = "DELETE"
)

// Mode is the set of ops that a table accepts.
type Mode int

const (
	// ReadWrite accepts PUT, PATCH and DELETE.
	ReadWrite Mode = iota
	// PatchOnly accepts only PATCH.
	PatchOnly
	// PutOnly accepts only PUT.
	PutOnly
)

// Scope limits the rows of a table that a user can change. Use OwnerScope or
// CustomScope.
type Scope interface {
	isScope()
}

type ownerScope struct {
	column string
}

func (ownerScope) isScope() {}

// OwnerScope scopes each row by its owner column. The column gets the user ID
// on insert, a write with another owner in data is forbidden, and the upsert,
// update and delete touch only the rows of the user.
func OwnerScope(column string) Scope {
	return ownerScope{column: column}
}

// CustomScope scopes rows with an SQL condition, for example list membership.
type CustomScope struct {
	// Where returns the SQL condition that limits the upsert, update and
	// delete to the rows that the user may change. alias is the quoted table
	// name and userParam is the SQL parameter with the user ID.
	// Where checks only the stored row. It does not check a PUT that inserts
	// a new row, or the new values of a PATCH (for example a new list_id).
	// Use Authorize for those.
	Where func(alias, userParam string) string
	// Authorize checks the new values of op before the write, for example
	// that the user is a member of the new list_id. current is the stored
	// row, or nil if there is none. A nil result allows the op. If Authorize
	// is nil, any user can insert a row with any scope value, and can move a
	// row that they may change to any scope value.
	Authorize func(ctx context.Context, tx pgx.Tx, userID string, op Op, current map[string]any) *Result
}

func (CustomScope) isScope() {}

// Table describes one synced table.
type Table struct {
	Name string
	// Columns are the column names that a client can write. Only these names
	// reach the SQL text.
	Columns []string
	Mode    Mode
	// KeepExistingOnPut makes a PUT of a stored row keep that row.
	KeepExistingOnPut bool
	Scope             Scope
}

// Rules holds the app-specific rules of the upload.
type Rules interface {
	// Check runs before the write, inside the savepoint of the op. It can
	// change op.Data, and ApplyOp writes the changed map. A nil result goes
	// on with the write. A Rejected result rejects the op. Any other result
	// writes nothing, keeps the work that Check did and accepts the op.
	Check(ctx context.Context, tx pgx.Tx, userID string, op Op) (*Result, error)
	// MapPgError turns a PostgreSQL error into a rejection. A nil result
	// uses the generic mapping.
	MapPgError(table string, err *pgconn.PgError) *Result
}

// Validator checks the data of a PUT or a PATCH, for example with a JSON schema.
type Validator interface {
	ValidatePut(table string, data map[string]any) error
	ValidatePatch(table string, data map[string]any) error
}

// Registry is the set of synced tables of an app and its rules. Rules and
// Validator can be nil.
type Registry struct {
	Tables    map[string]Table
	Rules     Rules
	Validator Validator
}

// readOnly lists the fields that the client cannot write. The server sets
// them, and the op carries the ID outside of data.
var readOnly = []string{"id", "created_at", "updated_at"}

// ColumnsOf returns the json tag names of the fields of the struct v.
func ColumnsOf(v any) []string {
	t := reflect.TypeOf(v)
	cols := make([]string, 0, t.NumField())
	for f := range t.Fields() {
		name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
		if name != "" && name != "-" {
			cols = append(cols, name)
		}
	}
	return cols
}

// DropReadOnly removes id, created_at and updated_at from data before a write.
func DropReadOnly(data map[string]any) {
	for _, k := range readOnly {
		delete(data, k)
	}
}
