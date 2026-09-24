CREATE TABLE clients (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    password_hash TEXT NOT NULL,
    access_version TEXT NOT NULL,
    default_language TEXT NOT NULL DEFAULT 'en' CHECK (default_language IN ('en', 'de', 'nl', 'fr'))
);
ALTER TABLE events ADD COLUMN client_id TEXT REFERENCES clients(id);
CREATE INDEX events_client_id ON events(client_id);
