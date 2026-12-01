CREATE TABLE administrator_totp (
    administrator_id TEXT PRIMARY KEY REFERENCES administrators(id),
    secret BLOB NOT NULL CHECK(length(secret)=20),
    last_counter INTEGER NOT NULL DEFAULT -1
);
CREATE TABLE browser_sessions (
    digest BLOB PRIMARY KEY,
    administrator_id TEXT NOT NULL REFERENCES administrators(id),
    expires INTEGER NOT NULL
);
CREATE TABLE browser_auth_limits (
    scope TEXT PRIMARY KEY, window INTEGER NOT NULL, failures INTEGER NOT NULL
);
