-- +goose Up
-- pending_user_id is the user whose password passed and whose TOTP step is
-- still open.
CREATE TABLE auth_requests (
    id                    uuid PRIMARY KEY,
    client_id             text NOT NULL,
    redirect_uri          text NOT NULL,
    state                 text,
    nonce                 text,
    scopes                text[] NOT NULL,
    response_type         text NOT NULL,
    response_mode         text,
    code_challenge        text,
    code_challenge_method text,
    prompt                text[],
    max_age               integer,
    login_hint            text,
    pending_user_id       uuid REFERENCES users (id) ON DELETE CASCADE,
    pending_until         timestamptz,
    user_id               uuid REFERENCES users (id) ON DELETE CASCADE,
    auth_session_id       uuid REFERENCES auth_sessions (id) ON DELETE CASCADE,
    auth_time             timestamptz,
    done                  boolean NOT NULL DEFAULT false,
    code_hash             bytea UNIQUE,
    created_at            timestamptz NOT NULL DEFAULT now(),
    expires_at            timestamptz NOT NULL
);

-- +goose Down
DROP TABLE auth_requests;
