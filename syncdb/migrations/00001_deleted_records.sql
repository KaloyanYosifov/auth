-- +goose Up
CREATE TABLE deleted_records (
    table_name text NOT NULL,
    id         uuid NOT NULL,
    user_id    uuid NOT NULL,
    deleted_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (table_name, id)
);

-- +goose Down
DROP TABLE deleted_records;
