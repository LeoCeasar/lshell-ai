CREATE TABLE recovery_identity (
    singleton INTEGER PRIMARY KEY CHECK(singleton=1),
    machine_key TEXT NOT NULL,
    policy_key TEXT NOT NULL
);
