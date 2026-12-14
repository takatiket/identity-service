CREATE TABLE account_roles (
    account_id BIGINT      NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
    role       TEXT        NOT NULL CHECK (role IN ('customer', 'author', 'admin')),
    granted_by BIGINT      NULL,
    granted_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (account_id, role)
);
