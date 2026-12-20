-- +goose Up
-- disabled_at is set by admin disable-user.
ALTER TABLE users ADD COLUMN disabled_at timestamptz;

ALTER TABLE auth_sessions ADD COLUMN user_agent text NOT NULL DEFAULT '';

-- started_at is the first login of the session. created_at stays the time of
-- the last login.
ALTER TABLE auth_sessions ADD COLUMN started_at timestamptz;
UPDATE auth_sessions SET started_at = created_at;
ALTER TABLE auth_sessions ALTER COLUMN started_at SET NOT NULL;
ALTER TABLE auth_sessions ALTER COLUMN started_at SET DEFAULT now();

-- +goose Down
ALTER TABLE auth_sessions DROP COLUMN started_at;
ALTER TABLE auth_sessions DROP COLUMN user_agent;
ALTER TABLE users DROP COLUMN disabled_at;
