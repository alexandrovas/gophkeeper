CREATE TABLE entries (
    user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    id uuid NOT NULL,
    version bigint NOT NULL DEFAULT 1 CHECK (version > 0),
    header bytea NOT NULL CHECK (octet_length(header) BETWEEN 1 AND 4096),
    body bytea NOT NULL CHECK (octet_length(body) > 0),
    updated_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (user_id, id)
);
