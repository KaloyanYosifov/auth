package syncupload_test

import (
	"slices"
	"testing"

	"github.com/KaloyanYosifov/go-shares/syncupload"
)

func TestColumnsOf(t *testing.T) {
	got := syncupload.ColumnsOf(struct {
		ID   string `json:"id"`
		Body string `json:"body"`
	}{})
	if want := []string{"id", "body"}; !slices.Equal(got, want) {
		t.Fatalf("ColumnsOf = %v, want %v", got, want)
	}
}

func TestDropReadOnly(t *testing.T) {
	data := map[string]any{
		"id":         "0b6f3c1e-8d2a-4c47-9a51-2f7e9d3b1a10",
		"created_at": "2026-10-19T10:00:00Z",
		"updated_at": "2026-10-19T10:00:00Z",
		"body":       "Lunch",
		"note":       nil,
	}
	syncupload.DropReadOnly(data)
	for _, k := range []string{"id", "created_at", "updated_at"} {
		if _, ok := data[k]; ok {
			t.Errorf("%s was not dropped", k)
		}
	}
	if data["body"] != "Lunch" {
		t.Errorf("body = %v, want Lunch", data["body"])
	}
	if v, ok := data["note"]; !ok || v != nil {
		t.Errorf("note = %v (present %v), want an explicit null that stays", v, ok)
	}
}
