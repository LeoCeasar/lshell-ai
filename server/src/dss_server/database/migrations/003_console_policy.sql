ALTER TABLE clients ADD COLUMN confirmed_version INTEGER;
ALTER TABLE clients ADD COLUMN confirmed_lease_expires INTEGER;
UPDATE clients SET confirmed_version=applied_version, confirmed_lease_expires=applied_lease_expires
    WHERE application_state='applied';
CREATE TABLE policy_group_versions (
    name TEXT NOT NULL, version INTEGER NOT NULL, permissions BLOB NOT NULL,
    PRIMARY KEY(name,version)
);
CREATE TABLE console_policy_sources (
    machine_id TEXT NOT NULL, generation INTEGER NOT NULL, version INTEGER NOT NULL,
    group_name TEXT, permissions BLOB NOT NULL,
    PRIMARY KEY(machine_id,generation),
    FOREIGN KEY(machine_id,generation,version) REFERENCES policy_versions(machine_id,generation,version)
);
CREATE INDEX console_group_members ON console_policy_sources(group_name);
