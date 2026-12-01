"""Center policy composition with previews and all-target transaction boundaries."""

from collections.abc import Mapping
from dataclasses import dataclass
import hashlib
import hmac

from dss_shared.authorization import identifier
from dss_shared.canonical import canonical_bytes, decode_canonical, MAX_EXACT_INTEGER
from dss_shared.policy import PolicyTable, require_fields

from dss_server.audit.records import record
from dss_server.clients.registry import Machine
from dss_server.errors import ServiceError

from .catalog import check_rule
from .signed import EMPTY_POLICY, policy_expands


_OFFLINE_AFTER = 60
_HEAD = "SELECT * FROM policy_versions WHERE machine_id=? AND generation=? ORDER BY version DESC LIMIT 50"


@dataclass(frozen=True)
class PolicyChange:
    machine: Machine
    before: dict
    after: dict
    old_group: str | None
    group: str | None
    overrides: dict
    digest: str
    expands: bool

    def view(self):
        return {"machine_id": self.machine.machine_id, "binding_generation": self.machine.generation,
                "previous_version": self.before["policy_version"], "previous": self.before["policy"],
                "candidate": self.after, "previous_group": self.old_group, "group": self.group,
                "overrides": self.overrides}


@dataclass(frozen=True)
class PolicyPlan:
    scope: str
    target: str
    action: str
    group_version: int | None
    previous_permissions: dict
    permissions: dict
    machines: tuple
    requires_otp: bool
    digest: str

    def view(self):
        return {"scope": self.scope, "target": self.target, "action": self.action, "group_version": self.group_version,
                "previous_permissions": self.previous_permissions, "permissions": self.permissions,
                "machines": [change.view() for change in self.machines],
                "requires_otp": self.requires_otp, "digest": self.digest}


def _group_head(db, name, version=None):
    query = "SELECT version,permissions FROM policy_group_versions WHERE name=?"
    row = (db.execute(query + " ORDER BY version DESC LIMIT 1", (name,)).fetchone() if version is None else
           db.execute(query + " AND version=?", (name, version)).fetchone())
    return (row["version"], decode_canonical(row["permissions"])) if row else (0, {})


def _document_rules(permissions):
    return {**EMPTY_POLICY, "permissions": permissions}


def _patched(permissions, updates):
    if not isinstance(updates, Mapping):
        raise ServiceError("INVALID_POLICY_CHANGES")
    result = dict(permissions)
    for capability, item in updates.items():
        rule = check_rule(capability, item)
        if rule is None:
            result.pop(capability, None)
        else:
            result[capability] = rule
    return result


def _changed_rules(before, after):
    return {name: {"old": before.get(name), "new": after.get(name)} for name in before.keys() | after.keys()
            if before.get(name) != after.get(name)}


class ConsolePolicies:
    def __init__(self, center):
        self.center = center
        self.policies = center.policies

    @staticmethod
    def _sources(db, machine, current):
        row = db.execute("SELECT group_name,permissions FROM console_policy_sources "
                         "WHERE machine_id=? AND generation=? AND version=?",
                         (machine.machine_id, machine.generation, current["policy_version"])).fetchone()
        if row is None:
            return None, current["policy"]["permissions"]
        return row["group_name"], decode_canonical(row["permissions"])

    def _current(self, db, machine):
        return self.policies.current(db, machine, require_fresh=False)["document"]

    def _members(self, db, group):
        for row in db.execute("SELECT s.machine_id,s.generation FROM console_policy_sources s JOIN clients c "
                              "USING(machine_id,generation) WHERE c.active=1 AND s.group_name=? AND s.version=("
                              "SELECT max(p.version) FROM policy_versions p WHERE p.machine_id=s.machine_id AND p.generation=s.generation) "
                              "ORDER BY s.machine_id", (group,)):
            yield Machine(*row)

    @staticmethod
    def groups(db):
        return [{"name": row["name"], "version": row["version"]} for row in db.execute(
            "SELECT name,max(version) AS version FROM policy_group_versions GROUP BY name ORDER BY name")]

    def machines(self, db):
        now = int(self.center.registry.clock())
        result = []
        for row in db.execute("SELECT * FROM clients WHERE active=1 ORDER BY machine_id"):
            machine = Machine(row["machine_id"], row["generation"])
            published = self._current(db, machine)
            group, _overrides = self._sources(db, machine, published)
            online = row["last_seen"] is not None and now - row["last_seen"] < _OFFLINE_AFTER
            compared = row["applied_version"] == published["policy_version"]
            state = row["application_state"] if compared and row["application_state"] else "pending"
            if not online and row["last_seen"] is not None:
                state = "offline"
            expired = row["confirmed_lease_expires"] is not None and row["confirmed_lease_expires"] <= now
            if state == "applied" and expired:
                state = "expired"
            result.append({"machine_id": machine.machine_id, "binding_generation": machine.generation,
                           "group": group, "last_seen": row["last_seen"], "online": online,
                           "published_version": published["policy_version"], "confirmed_version": row["confirmed_version"],
                           "reported_version": row["applied_version"], "application_state": state,
                           "lease_expired": expired, "lease_expires_at": row["confirmed_lease_expires"]})
        return result

    def details(self, db, scope, target):
        if not identifier(target):
            raise ServiceError("INVALID_POLICY_TARGET")
        if scope == "group":
            version, rules = _group_head(db, target)
            if not version:
                raise ServiceError("GROUP_NOT_FOUND", 404)
            history = db.execute("SELECT version FROM policy_group_versions WHERE name=? ORDER BY version DESC LIMIT 50", (target,))
            return {"target": target, "version": version, "permissions": rules, "effective": rules,
                    "group": target, "members": [machine.machine_id for machine in self._members(db, target)],
                    "history": [row["version"] for row in history]}
        if scope != "machine":
            raise ServiceError("INVALID_POLICY_TARGET")
        machine = self.center.registry.active(db, target)
        current = self._current(db, machine)
        group, overrides = self._sources(db, machine, current)
        history = db.execute(_HEAD, (target, machine.generation))
        return {"target": target, "binding_generation": machine.generation, "version": current["policy_version"],
                "permissions": overrides, "effective": current["policy"]["permissions"], "group": group,
                "history": [row["version"] for row in history]}

    def _machine_change(self, db, machine, current, old_group, group, overrides, policy):
        expected = current["policy_version"]
        for name, rule in policy["permissions"].items():
            if rule["decision"] != "deny":
                check_rule(name, rule)
        normalized, digest, expands = self.policies.preview(db, machine, policy, expected=expected)
        return PolicyChange(machine, current, normalized, old_group, group, overrides, digest, expands)

    def _edit_machine(self, db, target, action, candidate):
        machine = self.center.registry.active(db, target)
        current = self._current(db, machine)
        old_group, overrides = self._sources(db, machine, current)
        if action == "reset":
            return self._machine_change(db, machine, current, old_group, None, {}, EMPTY_POLICY), 0
        if action == "rollback":
            row = db.execute("SELECT document FROM policy_versions WHERE machine_id=? AND generation=? AND version=?",
                             (target, machine.generation, candidate["version"])).fetchone()
            if row is None:
                raise ServiceError("POLICY_VERSION_NOT_FOUND", 404)
            historical = decode_canonical(row["document"])["policy"]
            return self._machine_change(db, machine, current, old_group, None, historical["permissions"], historical), 0
        target_group = candidate.get("group", old_group)
        group_version, group_rules = _group_head(db, target_group)
        if target_group is not None and not group_version:
            raise ServiceError("GROUP_NOT_FOUND", 404)
        overrides = _patched(overrides, candidate["changes"])
        policy = {**current["policy"], "permissions": {**group_rules, **overrides}}
        return self._machine_change(db, machine, current, old_group, target_group, overrides, policy), group_version

    def plan(self, db, candidate):
        require_fields(candidate, {"scope", "target", "action"}, {"changes", "group", "version"})
        scope, target, action = (candidate[key] for key in ("scope", "target", "action"))
        if scope not in ("machine", "group") or not identifier(target) or action not in ("edit", "reset", "rollback"):
            raise ServiceError("INVALID_POLICY_TARGET")
        base = {"scope", "target", "action"}
        if action == "edit":
            require_fields(candidate, base | {"changes"}, {"group"} if scope == "machine" else set())
            if candidate.get("group") is not None and not identifier(candidate["group"]):
                raise ServiceError("INVALID_POLICY_TARGET")
        elif action == "rollback":
            require_fields(candidate, base | {"version"})
            if type(candidate["version"]) is not int or candidate["version"] < 1:
                raise ServiceError("INVALID_POLICY_VERSION")
        else:
            require_fields(candidate, base)

        if scope == "machine":
            change, group_version = self._edit_machine(db, target, action, candidate)
            permissions, machines, expands = change.overrides, (change,), change.expands
            _, old = self._sources(db, change.machine, change.before)
        else:
            group_version, old = _group_head(db, target)
            if group_version == 0 and action != "edit":
                raise ServiceError("GROUP_NOT_FOUND", 404)
            if group_version >= MAX_EXACT_INTEGER:
                raise ServiceError("POLICY_VERSION_EXHAUSTED", 409)
            if action == "edit":
                permissions = _patched(old, candidate["changes"])
            elif action == "reset":
                permissions = {}
            else:
                version, permissions = _group_head(db, target, candidate["version"])
                if not version:
                    raise ServiceError("POLICY_VERSION_NOT_FOUND", 404)
                permissions = _patched({}, permissions)
            machines = []
            for machine in self._members(db, target):
                current = self._current(db, machine)
                old_group, overrides = self._sources(db, machine, current)
                policy = {**current["policy"], "permissions": {**permissions, **overrides}}
                machines.append(self._machine_change(db, machine, current, old_group, target, overrides, policy))
            machines = tuple(machines)
            expands = policy_expands(PolicyTable.from_data(_document_rules(old)), PolicyTable.from_data(_document_rules(permissions)))
            expands = expands or any(change.expands for change in machines)
        material = {"scope": scope, "target": target, "action": action, "group_version": group_version,
                    "previous_permissions": old, "permissions": permissions,
                    "machines": [change.view() for change in machines], "requires_otp": expands,
                    "rollback_version": candidate.get("version")}
        digest = hashlib.sha256(canonical_bytes(material)).hexdigest()
        return PolicyPlan(scope, target, action, group_version, old, permissions, machines, expands, digest)

    @staticmethod
    def verify_confirmation(plan, confirmation):
        if (not isinstance(confirmation, str) or len(confirmation) != 64 or not confirmation.isascii()
                or not hmac.compare_digest(plan.digest, confirmation)):
            raise ServiceError("POLICY_PREVIEW_CHANGED", 409)

    def publish(self, db, plan, actor):
        versions = {}
        group_version = None
        now = int(self.policies.clock())
        if plan.scope == "group":
            group_version = plan.group_version + 1
            _, old_rules = _group_head(db, plan.target)
            db.execute("INSERT INTO policy_group_versions VALUES(?,?,?)",
                       (plan.target, group_version, canonical_bytes(plan.permissions)))
            record(db, now, "group_policy_" + plan.action, "administrator", actor=actor,
                   details={"group": plan.target, "version": group_version, "previous_version": plan.group_version,
                            "changes": _changed_rules(old_rules, plan.permissions)})
        for change in plan.machines:
            machine = change.machine
            previous = change.before["policy_version"]
            signed = self.policies.publish(db, machine, change.after, expected=previous, confirmation=change.digest, actor=actor)
            version = signed["document"]["policy_version"]
            db.execute("INSERT INTO console_policy_sources VALUES(?,?,?,?,?) ON CONFLICT(machine_id,generation) DO UPDATE "
                       "SET version=excluded.version,group_name=excluded.group_name,permissions=excluded.permissions",
                       (machine.machine_id, machine.generation, version, change.group, canonical_bytes(change.overrides)))
            record(db, now, "console_policy_" + plan.action, "administrator", actor=actor, machine_id=machine.machine_id,
                   generation=machine.generation, details={"previous_version": previous, "version": version,
                                                          "previous_group": change.old_group, "group": change.group,
                                                          "changes": _changed_rules(change.before["policy"]["permissions"],
                                                                                    change.after["permissions"])})
            versions[machine.machine_id] = version
        return {"versions": versions, "group_version": group_version}
