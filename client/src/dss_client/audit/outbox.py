"""Bounded, durable delivery of status only, scoped to the originating binding."""

import hashlib

from dss_shared.authorization import RequestState
from dss_shared.canonical import canonical_bytes, decode_canonical
from dss_shared.protocol import EXECUTION_ERROR_CODES, ExecutionSummary


CAPACITY = 256
_TERMINAL = "('SUCCESS','FAILED','UNKNOWN')"
_BASE = (" FROM remote_requests m JOIN requests r ON r.id=m.request_id"
         " LEFT JOIN remote_outbox o ON o.request_id=m.request_id")


def has_capacity(db, serial):
    used, = db.execute(
        "SELECT count(*) FROM remote_requests m JOIN requests r ON r.id=m.request_id "
        "WHERE m.serial=? AND m.summary_closed=0 AND r.state NOT IN ('EXPIRED','REVOKED','REJECTED')", (serial,),
    ).fetchone()
    return used < CAPACITY


def stage(db, row, *, log_recorded=False, elapsed_ms=None):
    reason = row["reason"]
    if reason is not None and reason not in EXECUTION_ERROR_CODES:
        reason = "OPERATION_UNAVAILABLE"
    event = hashlib.sha256(("dss:execution:" + row["id"]).encode("ascii")).hexdigest()
    summary = ExecutionSummary(event, row["id"], RequestState(row["state"]), elapsed_ms, reason,
                               bool(row["log_missing"]) and not log_recorded)
    db.execute("INSERT INTO remote_outbox(request_id,payload,disposition) "
               "SELECT request_id,?,'new' FROM remote_requests WHERE request_id=? AND summary_closed=0 "
               "ON CONFLICT(request_id) DO NOTHING", (canonical_bytes(summary.as_data()), row["id"]))


def recover(db, serial):
    # Called before dispatch workers start. A persisted result whose log write
    # or finalization was interrupted retains its conservative missing flag.
    rows = db.execute("SELECT r.*" + _BASE + " WHERE m.serial=? AND m.summary_closed=0 AND o.request_id IS NULL AND r.state IN "
                      + _TERMINAL, (serial,)).fetchall()
    for row in rows:
        stage(db, row)
    db.execute("UPDATE remote_outbox SET disposition='retry' WHERE disposition='new' AND request_id IN "
               "(SELECT request_id FROM remote_requests WHERE serial=?)", (serial,))


def take(db, serial, now_ms):
    row = db.execute("SELECT o.payload, o.disposition" + _BASE +
                     " WHERE m.serial=? AND o.disposition IN ('new','retry') ORDER BY"
                     " o.attempted_at, r.created, r.id LIMIT 1", (serial,)).fetchone()
    if row is None:
        return None
    summary = ExecutionSummary.from_data(decode_canonical(row["payload"]))
    # Mark an attempt before the POST, including across a process exit.
    db.execute("UPDATE remote_outbox SET disposition='retry',attempted_at="
               "max(?,1+(SELECT max(attempted_at) FROM remote_outbox)) WHERE request_id=?",
               (now_ms, summary.request_id))
    return summary, row["disposition"] == "retry"


def acknowledge(db, serial, summary):
    deleted = db.execute("DELETE FROM remote_outbox WHERE request_id=? AND payload=? AND "
                         "request_id IN (SELECT request_id FROM remote_requests WHERE serial=?)",
                         (summary.request_id, canonical_bytes(summary.as_data()), serial)).rowcount
    if deleted:
        db.execute("UPDATE remote_requests SET summary_closed=1 WHERE request_id=?", (summary.request_id,))


def retire(db, serial):
    db.execute("UPDATE remote_requests SET summary_closed=1 WHERE serial=?", (serial,))
    return db.execute("DELETE FROM remote_outbox WHERE request_id IN "
                      "(SELECT request_id FROM remote_requests WHERE serial=?)", (serial,)).rowcount
