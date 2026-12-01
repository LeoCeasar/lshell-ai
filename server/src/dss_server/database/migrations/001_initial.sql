CREATE TABLE administrators (
    id TEXT PRIMARY KEY, username TEXT NOT NULL UNIQUE, password_hash TEXT NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1 CHECK(enabled IN (0,1))
);
CREATE TABLE admin_sessions (
    digest BLOB PRIMARY KEY, administrator_id TEXT NOT NULL REFERENCES administrators(id), expires INTEGER NOT NULL
);
CREATE TABLE enrollments (
    digest BLOB PRIMARY KEY, machine_id TEXT NOT NULL, generation INTEGER NOT NULL, expires INTEGER NOT NULL, used_at INTEGER
);
CREATE TABLE clients (
    machine_id TEXT NOT NULL, generation INTEGER NOT NULL, created INTEGER NOT NULL,
    active INTEGER NOT NULL DEFAULT 1 CHECK(active IN (0,1)), retired_at INTEGER, retired_reason TEXT,
    last_seen INTEGER, applied_version INTEGER, application_state TEXT, applied_digest TEXT, applied_lease_expires INTEGER,
    ack_sequence INTEGER NOT NULL DEFAULT 0, retirement_digest BLOB NOT NULL,
    PRIMARY KEY(machine_id, generation)
);
CREATE UNIQUE INDEX clients_one_active ON clients(machine_id) WHERE active=1;
CREATE TABLE client_certificates (
    fingerprint TEXT PRIMARY KEY, machine_id TEXT NOT NULL, generation INTEGER NOT NULL,
    certificate TEXT NOT NULL, expires INTEGER NOT NULL, status TEXT NOT NULL DEFAULT 'active',
    rotated_to TEXT REFERENCES client_certificates(fingerprint), rotation_csr TEXT, rotation_time INTEGER,
    FOREIGN KEY(machine_id, generation) REFERENCES clients(machine_id, generation)
);
CREATE UNIQUE INDEX certificates_one_active ON client_certificates(machine_id,generation) WHERE status='active';
CREATE TABLE client_unbind_events (
    machine_id TEXT NOT NULL, generation INTEGER NOT NULL, event_id TEXT NOT NULL,
    fingerprint TEXT REFERENCES client_certificates(fingerprint), acknowledged_at INTEGER NOT NULL,
    PRIMARY KEY(machine_id,generation,event_id), FOREIGN KEY(machine_id,generation) REFERENCES clients(machine_id,generation)
);
CREATE TABLE policy_versions (
    machine_id TEXT NOT NULL, generation INTEGER NOT NULL, version INTEGER NOT NULL,
    issued_at INTEGER NOT NULL, expires INTEGER NOT NULL, document BLOB NOT NULL, signature TEXT NOT NULL,
    actor TEXT, PRIMARY KEY(machine_id,generation,version),
    FOREIGN KEY(machine_id,generation) REFERENCES clients(machine_id,generation)
);
CREATE TABLE operation_requests (
    id TEXT PRIMARY KEY, machine_id TEXT NOT NULL, generation INTEGER NOT NULL, policy_version INTEGER NOT NULL,
    requester_uid INTEGER NOT NULL, binding BLOB NOT NULL, digest TEXT NOT NULL, state TEXT NOT NULL,
    created INTEGER NOT NULL, expires INTEGER NOT NULL,
    FOREIGN KEY(machine_id,generation,policy_version) REFERENCES policy_versions(machine_id,generation,version)
);
CREATE INDEX operation_requests_owner ON operation_requests(machine_id,generation,state);
CREATE TABLE authorization_grants (
    request_id TEXT PRIMARY KEY REFERENCES operation_requests(id), code_digest BLOB, expires INTEGER,
    approver TEXT REFERENCES administrators(id), redeemer_uid INTEGER, mistakes INTEGER NOT NULL DEFAULT 0,
    issued INTEGER NOT NULL DEFAULT 0, consumed_at INTEGER
);
CREATE TABLE retired_codes (
    request_id TEXT NOT NULL REFERENCES operation_requests(id), code_digest BLOB NOT NULL,
    PRIMARY KEY(request_id,code_digest)
);
CREATE TABLE redemption_limits (scope TEXT PRIMARY KEY, window INTEGER NOT NULL, used INTEGER NOT NULL);
CREATE TABLE execution_records (
    request_id TEXT PRIMARY KEY REFERENCES operation_requests(id), state TEXT NOT NULL, elapsed_ms INTEGER,
    error_code TEXT, log_missing INTEGER NOT NULL CHECK(log_missing IN (0,1)), recorded_at INTEGER NOT NULL
);
CREATE TABLE status_events (
    event_id TEXT PRIMARY KEY, request_id TEXT NOT NULL REFERENCES operation_requests(id), digest TEXT NOT NULL
);
CREATE TABLE audit_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT, timestamp INTEGER NOT NULL, action TEXT NOT NULL,
    actor_type TEXT NOT NULL, actor TEXT, machine_id TEXT, generation INTEGER,
    request_id TEXT, details BLOB
);
