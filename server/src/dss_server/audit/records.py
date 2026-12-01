"""Structured central audit without request bodies, credentials or output."""

from dss_shared.canonical import canonical_bytes, decode_canonical


def record(db, now, action, kind, *, actor=None, machine_id=None, generation=None, request_id=None, details=None):
    db.execute("INSERT INTO audit_logs(timestamp,action,actor_type,actor,machine_id,generation,request_id,details) "
               "VALUES(?,?,?,?,?,?,?,?)", (now, action, kind, actor, machine_id, generation, request_id,
                                            canonical_bytes(details) if details is not None else None))


def recent(db, *, before=None):
    select = "SELECT a.*, r.binding FROM audit_logs a LEFT JOIN operation_requests r ON r.id=a.request_id "
    if before is None:
        rows = db.execute(select + "ORDER BY a.id DESC LIMIT 50")
    else:
        rows = db.execute(select + "WHERE a.id<? ORDER BY a.id DESC LIMIT 50", (before,))
    events = []
    for row in rows:
        event = dict(row)
        event["details"] = decode_canonical(event["details"]) if event["details"] is not None else None
        binding = event.pop("binding")
        if binding is not None:
            source = decode_canonical(binding)
            event["request_context"] = {key: source[key] for key in (
                "requester_uid", "operation", "parameters", "resource_id", "policy_generation",
            )}
        events.append(event)
    return events


def prune(db, now, retention_days):
    if type(retention_days) is not int or retention_days < 1 or retention_days > (2**63 - 1) // 86400:
        raise ValueError("audit retention requires a positive number of days")
    cutoff = now - retention_days * 86400
    removed = db.execute("DELETE FROM audit_logs WHERE timestamp<?", (cutoff,)).rowcount
    if removed:
        record(db, now, "audit_retention_pruned", "system", details={"cutoff": cutoff, "removed": removed})
    return removed
