package authverify

import "context"

type userKey struct{}

type user struct {
	id    string
	email string
}

func withUser(ctx context.Context, id, email string) context.Context {
	return context.WithValue(ctx, userKey{}, user{id: id, email: email})
}

// UserID returns the user ID that RequireUser put in ctx, or "" if there is none.
func UserID(ctx context.Context) string {
	u, _ := ctx.Value(userKey{}).(user)
	return u.id
}

// Email returns the email that RequireUser put in ctx, or "" if there is none.
func Email(ctx context.Context) string {
	u, _ := ctx.Value(userKey{}).(user)
	return u.email
}
