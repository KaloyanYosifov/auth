package authverifytest_test

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/KaloyanYosifov/auth/authverify"
	"github.com/KaloyanYosifov/auth/authverify/authverifytest"
)

func TestIssuerTokenPasses(t *testing.T) {
	i := authverifytest.NewIssuer(t)
	v, err := authverify.New(i.Config("tg-api"))
	if err != nil {
		t.Fatal(err)
	}

	const id = "0b6f3c2e-6f0a-4f43-9d55-6a1f7c0e9a11"
	var gotID, gotEmail string
	h := v.RequireUser(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotID = authverify.UserID(r.Context())
		gotEmail = authverify.Email(r.Context())
		w.WriteHeader(http.StatusNoContent)
	}))

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("Authorization", "Bearer "+i.Token(t, id, "a@example.com", "tg-api"))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusNoContent {
		t.Fatalf("status = %d, body %s", rec.Code, rec.Body.String())
	}
	if gotID != id {
		t.Errorf("UserID = %q, want %q", gotID, id)
	}
	if gotEmail != "a@example.com" {
		t.Errorf("Email = %q", gotEmail)
	}
}
