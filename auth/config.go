package auth

// Audiences are the JWT audiences of the app. An access token gets API and
// Sync, and an MFA token gets MFA.
type Audiences struct {
	API  string
	Sync string
	MFA  string
}

// Config holds the app-specific names of the auth code. go-shares has no
// default values, so each app sets all fields. NewHandlers panics when a field
// is empty.
type Config struct {
	// Issuer is the JWT issuer.
	Issuer    string
	Audiences Audiences
	// TOTPIssuer is the issuer name that authenticator apps show.
	TOTPIssuer string
	// RefreshCookieName is the name of the HttpOnly refresh token cookie.
	RefreshCookieName string
	// CSRFValue is the value that cookie requests must send in X-Requested-With.
	CSRFValue string
}
