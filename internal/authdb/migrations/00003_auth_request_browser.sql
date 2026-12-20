-- +goose Up
-- browser_hash is the SHA-256 of the browser cookie secret of the browser that
-- first opened the login page of the request. Only that browser can use the
-- request.
ALTER TABLE auth_requests ADD COLUMN browser_hash bytea;

-- +goose Down
ALTER TABLE auth_requests DROP COLUMN browser_hash;
