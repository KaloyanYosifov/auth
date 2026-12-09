-- +goose Up
CREATE EXTENSION IF NOT EXISTS citext;

CREATE TABLE users (
    id              uuid PRIMARY KEY,
    email           citext NOT NULL UNIQUE,
    password_hash   text NOT NULL,
    totp_secret_enc bytea,
    totp_enabled    boolean NOT NULL DEFAULT false,
    totp_last_step  bigint,
    role            text NOT NULL CHECK (role IN ('admin', 'user')),
    failed_logins   integer NOT NULL DEFAULT 0,
    locked_until    timestamptz,
    created_at      timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE invites (
    token_hash    bytea PRIMARY KEY,
    email         citext NOT NULL,
    role          text NOT NULL CHECK (role IN ('admin', 'user')),
    expires_at    timestamptz NOT NULL,
    used_at       timestamptz
);

CREATE TABLE recovery_codes (
    user_id   uuid NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    code_hash bytea NOT NULL,
    used_at   timestamptz,
    PRIMARY KEY (user_id, code_hash)
);

-- One login on the auth host. secret_hash is the SHA-256 of the cookie secret.
CREATE TABLE auth_sessions (
    id           uuid PRIMARY KEY,
    user_id      uuid NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    secret_hash  bytea NOT NULL,
    created_at   timestamptz NOT NULL DEFAULT now(),
    last_seen_at timestamptz NOT NULL DEFAULT now(),
    expires_at   timestamptz NOT NULL,
    revoked_at   timestamptz
);

CREATE INDEX auth_sessions_user_idx ON auth_sessions (user_id);

-- family_id is the token family of one client login.
CREATE TABLE refresh_tokens (
    id              uuid PRIMARY KEY,
    user_id         uuid NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    family_id       uuid NOT NULL,
    token_hash      bytea NOT NULL UNIQUE,
    client_id       text NOT NULL,
    auth_session_id uuid NOT NULL REFERENCES auth_sessions (id) ON DELETE CASCADE,
    scopes          text[] NOT NULL,
    audience        text[] NOT NULL,
    auth_time       timestamptz NOT NULL,
    created_at      timestamptz NOT NULL DEFAULT now(),
    last_used_at    timestamptz NOT NULL DEFAULT now(),
    expires_at      timestamptz NOT NULL,
    revoked_at      timestamptz,
    replaced_by     uuid
);

CREATE INDEX refresh_tokens_user_idx ON refresh_tokens (user_id);
CREATE INDEX refresh_tokens_family_idx ON refresh_tokens (family_id);
CREATE INDEX refresh_tokens_auth_session_idx ON refresh_tokens (auth_session_id);

-- +goose Down
DROP TABLE refresh_tokens;
DROP TABLE auth_sessions;
DROP TABLE recovery_codes;
DROP TABLE invites;
DROP TABLE users;
