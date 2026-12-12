CREATE TABLE users (
    id uuid PRIMARY KEY,
    login text NOT NULL UNIQUE CHECK (login ~ '^[a-z][a-z0-9._-]{2,31}$'),
    role text NOT NULL CHECK (role IN ('user', 'specialist')),
    password_hash text NOT NULL
);
CREATE TABLE sessions (
    token_hash bytea PRIMARY KEY CHECK (octet_length(token_hash) = 32),
    user_id uuid NOT NULL REFERENCES users(id),
    expires_at timestamptz NOT NULL,
    revoked_at timestamptz
);
CREATE INDEX sessions_expiry ON sessions(expires_at);
CREATE TABLE tickets (
    id uuid PRIMARY KEY,
    author_id uuid NOT NULL REFERENCES users(id),
    assignee_id uuid REFERENCES users(id),
    state text NOT NULL CHECK (state IN ('new', 'in_progress', 'closed')),
    title text NOT NULL CHECK (char_length(btrim(title)) BETWEEN 1 AND 200),
    created_at timestamptz NOT NULL,
    public_updated_at timestamptz NOT NULL,
    public_revision bigint NOT NULL CHECK (public_revision >= 1),
    public_message_count bigint NOT NULL CHECK (public_message_count >= 1),
    next_note_seq bigint NOT NULL CHECK (next_note_seq >= 1),
    CHECK ((state = 'new' AND assignee_id IS NULL)
        OR (state = 'in_progress' AND assignee_id IS NOT NULL) OR state = 'closed')
);
CREATE INDEX tickets_author ON tickets(author_id, created_at DESC, id DESC);
CREATE INDEX tickets_assignee ON tickets(assignee_id, created_at DESC, id DESC);
CREATE INDEX tickets_queue ON tickets(created_at DESC, id DESC)
    WHERE state = 'new' AND assignee_id IS NULL;
CREATE TABLE public_messages (
    id uuid PRIMARY KEY,
    ticket_id uuid NOT NULL REFERENCES tickets(id),
    author_id uuid NOT NULL REFERENCES users(id),
    seq bigint NOT NULL CHECK (seq >= 1),
    body text NOT NULL CHECK (char_length(btrim(body)) BETWEEN 1 AND 4000),
    created_at timestamptz NOT NULL,
    UNIQUE(ticket_id, seq)
);
CREATE TABLE internal_notes (
    id uuid PRIMARY KEY,
    ticket_id uuid NOT NULL REFERENCES tickets(id),
    author_id uuid NOT NULL REFERENCES users(id),
    seq bigint NOT NULL CHECK (seq >= 1),
    body text NOT NULL CHECK (char_length(btrim(body)) BETWEEN 1 AND 4000),
    created_at timestamptz NOT NULL,
    UNIQUE(ticket_id, seq)
);
