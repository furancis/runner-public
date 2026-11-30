"""Durable MCP Events transport, without a task scheduler or task authority.

The caller supplies authenticated principals, deterministic authorisation, an
opaque-reference secret store, and a connection-time validated HTTPS transport.
See docs/events.md for the trust boundaries and the intentionally small schema
subset. Standard library only; Python 3.11+.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import ipaddress
import json
import math
import os
import re
import secrets
import sqlite3
import threading
import time
from contextlib import contextmanager
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Mapping, Protocol
from urllib.parse import urlsplit


MAX_EVENT_BYTES = 262_144
_UNSET = object()


class EventError(Exception):
    """Safe, non-secret operational error."""


class ValidationError(EventError):
    pass


class AuthorisationError(EventError):
    pass


class ConflictError(EventError):
    pass


class CallbackEndpointError(EventError):
    code = -32015

    def __init__(self, reason: str):
        self.reason = reason
        super().__init__(f"CallbackEndpointError: {reason}")


class SecretStore(Protocol):
    def put(self, value: bytes) -> str: ...
    def get(self, reference: str) -> bytes: ...
    def delete(self, reference: str) -> None: ...


class Transport(Protocol):
    def post(self, url: str, body: bytes,
             headers: Mapping[str, str]) -> tuple[int, bytes]: ...


@dataclass(frozen=True)
class EffectEvidence:
    """Returned only by a trusted verifier that resolves real immutable evidence."""

    event_id: str
    subscription_id: str
    task_ref: str
    immutable_receipt_ref: str
    operation_ref: str
    observed_sha256: str
    observed_at: str
    completion_verified: bool = False


def _canonical(value: Any) -> bytes:
    try:
        return json.dumps(value, sort_keys=True, separators=(",", ":"),
                          ensure_ascii=False, allow_nan=False).encode("utf-8")
    except (ValueError, TypeError, UnicodeError, RecursionError):
        raise ValidationError("Value is not finite, serialisable JSON") from None


def _finite_number(value: Any) -> bool:
    return type(value) is int or type(value) is float and math.isfinite(value)


def _text(value: Any, label: str, limit: int = 2048) -> str:
    if (not isinstance(value, str) or not value or len(value) > limit
            or any(ord(c) < 32 for c in value)):
        raise ValidationError(f"Invalid {label}")
    return value


def _object(value: Any, label: str) -> dict[str, Any]:
    if not isinstance(value, dict) or not all(isinstance(k, str) for k in value):
        raise ValidationError(f"Invalid {label}")
    if len(_canonical(value)) > MAX_EVENT_BYTES:
        raise ValidationError(f"Oversized {label}")
    # Disconnect caller-owned mutable objects from persisted/authorised values.
    return json.loads(_canonical(value))


def _iso(timestamp: float) -> str:
    try:
        return datetime.fromtimestamp(timestamp, timezone.utc).isoformat().replace("+00:00", "Z")
    except (ValueError, OverflowError, OSError):
        raise ValidationError("Time is outside the supported UTC range") from None


def _timestamp(value: Any) -> str:
    value = _text(value, "timestamp", 64)
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            raise ValueError
        return parsed.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")
    except (ValueError, OverflowError):
        raise ValidationError("Timestamp must include a valid timezone") from None


def _url(value: Any) -> str:
    value = _text(value, "callback URL", 8192)
    try:
        parsed = urlsplit(value)
        if (parsed.scheme != "https" or not parsed.hostname or parsed.username
                or parsed.password or parsed.fragment or any(c.isspace() for c in value)):
            raise ValueError
        _ = parsed.port
        host = parsed.hostname.rstrip(".").lower()
        if host == "localhost" or host.endswith((".localhost", ".local")):
            raise ValueError
        try:
            address = ipaddress.ip_address(host)
        except ValueError:
            address = None
        if address is not None and not address.is_global:
            raise ValueError
    except (ValueError, UnicodeError):
        raise ValidationError("Callback must be a structurally valid public HTTPS URL") from None
    return value


def _decode_secret(value: Any) -> bytes:
    if (not isinstance(value, str) or not value.startswith("whsec_")
            or not 38 <= len(value) <= 94):
        raise ValidationError("Invalid webhook signing key")
    try:
        key = base64.b64decode(value[6:], validate=True)
    except (ValueError, TypeError):
        raise ValidationError("Invalid webhook signing key") from None
    if not 24 <= len(key) <= 64:
        raise ValidationError("Invalid webhook signing key length")
    return key


def _cursor(name: str, sequence: int) -> str:
    raw = _canonical({"v": 1, "stream": name, "seq": sequence})
    return "mcp1_" + base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _read_cursor(value: Any, name: str, latest: int) -> int:
    if not isinstance(value, str) or not value.startswith("mcp1_") or len(value) > 1024:
        raise ValidationError("Invalid replay cursor")
    try:
        encoded = value[5:]
        item = json.loads(base64.b64decode(encoded + "=" * (-len(encoded) % 4),
                                         altchars=b"-_", validate=True))
        sequence = item["seq"]
        if (set(item) != {"v", "stream", "seq"} or item["v"] != 1
                or item["stream"] != name or type(sequence) is not int
                or not 0 <= sequence <= latest):
            raise ValueError
        return sequence
    except (ValueError, KeyError, TypeError, UnicodeError):
        raise ValidationError("Invalid or future replay cursor") from None


_SCHEMA_KEYS = {
    "$schema", "title", "description", "type", "enum", "const", "properties",
    "required", "additionalProperties", "items", "minLength", "maxLength",
    "minimum", "maximum", "minItems", "maxItems", "minProperties", "maxProperties",
}
_TYPES = {"object", "array", "string", "number", "integer", "boolean", "null"}


def _validate_schema(schema: Any, depth: int = 0) -> None:
    if depth > 32 or not isinstance(schema, dict) or set(schema) - _SCHEMA_KEYS:
        raise ValidationError("Unsupported event schema; use the documented strict subset")
    types = schema.get("type")
    if types is not None:
        types = [types] if isinstance(types, str) else types
        if (not isinstance(types, list) or not types
                or any(not isinstance(t, str) or t not in _TYPES for t in types)):
            raise ValidationError("Invalid schema type")
    properties = schema.get("properties", {})
    if not isinstance(properties, dict) or not all(isinstance(k, str) for k in properties):
        raise ValidationError("Invalid schema properties")
    for item in properties.values():
        _validate_schema(item, depth + 1)
    required = schema.get("required", [])
    if (not isinstance(required, list) or not all(isinstance(k, str) for k in required)
            or len(set(required)) != len(required)):
        raise ValidationError("Invalid required fields")
    additional = schema.get("additionalProperties", True)
    if isinstance(additional, dict):
        _validate_schema(additional, depth + 1)
    elif type(additional) is not bool:
        raise ValidationError("Invalid additionalProperties")
    if "items" in schema:
        _validate_schema(schema["items"], depth + 1)
    for key in ("minLength", "maxLength", "minItems", "maxItems", "minProperties", "maxProperties"):
        if key in schema and (type(schema[key]) is not int or schema[key] < 0):
            raise ValidationError("Invalid schema bound")
    for key in ("minimum", "maximum"):
        if key in schema and not _finite_number(schema[key]):
            raise ValidationError("Invalid schema bound")
    if "enum" in schema and (not isinstance(schema["enum"], list) or not schema["enum"]):
        raise ValidationError("Invalid schema enum")
    _canonical(schema)


def _validate(value: Any, schema: Mapping[str, Any], depth: int = 0) -> None:
    if depth > 32:
        raise ValidationError("Event exceeds supported nesting depth")
    predicates = {
        "object": lambda x: isinstance(x, dict), "array": lambda x: isinstance(x, list),
        "string": lambda x: isinstance(x, str), "integer": lambda x: type(x) is int,
        "number": _finite_number,
        "boolean": lambda x: type(x) is bool, "null": lambda x: x is None,
    }
    kinds = schema.get("type")
    if kinds is not None:
        kinds = [kinds] if isinstance(kinds, str) else kinds
        if not any(predicates[k](value) for k in kinds):
            raise ValidationError("Event schema type mismatch")
    if "enum" in schema and _canonical(value) not in [_canonical(x) for x in schema["enum"]]:
        raise ValidationError("Event value is outside schema enum")
    if "const" in schema and _canonical(value) != _canonical(schema["const"]):
        raise ValidationError("Event value differs from schema constant")
    if isinstance(value, dict):
        if any(k not in value for k in schema.get("required", [])):
            raise ValidationError("Event is missing a required field")
        props = schema.get("properties", {})
        extra = schema.get("additionalProperties", True)
        for key, item in value.items():
            if key in props:
                _validate(item, props[key], depth + 1)
            elif extra is False:
                raise ValidationError("Event contains an unsupported field")
            elif isinstance(extra, dict):
                _validate(item, extra, depth + 1)
        bounds = ("minProperties", "maxProperties")
    elif isinstance(value, list):
        if "items" in schema:
            for item in value:
                _validate(item, schema["items"], depth + 1)
        bounds = ("minItems", "maxItems")
    elif isinstance(value, str):
        bounds = ("minLength", "maxLength")
    else:
        bounds = None
    if bounds and (len(value) < schema.get(bounds[0], 0) or len(value) > schema.get(bounds[1], math.inf)):
        raise ValidationError("Event length is outside schema bounds")
    if type(value) in (int, float):
        if value < schema.get("minimum", -math.inf) or value > schema.get("maximum", math.inf):
            raise ValidationError("Event number is outside schema bounds")


@dataclass(frozen=True)
class _EventDefinition:
    name: str
    description: str
    input_schema: dict[str, Any]
    payload_schema: dict[str, Any]
    matcher: Callable[[dict[str, Any], dict[str, Any]], bool]


class EventService:
    """A caller-driven protocol adapter. It never runs background work itself."""

    def __init__(self, db_path: str | Path, secret_store: SecretStore,
                 authorise: Callable[[str, str, dict[str, Any], str], bool],
                 transport: Transport, clock: Callable[[], float] = time.time, *,
                 default_ttl_ms: int = 3_600_000, rotation_window_seconds: float = 300,
                 lease_seconds: float = 30, max_attempts: int = 8,
                 retry_base_seconds: float = 1, retry_max_seconds: float = 300,
                 receipt_verifier: Callable[..., EffectEvidence | None] | None = None):
        timings = (rotation_window_seconds, lease_seconds, retry_base_seconds, retry_max_seconds)
        try:
            valid_timings = all(type(t) in (int, float) and math.isfinite(float(t)) for t in timings)
        except OverflowError:
            valid_timings = False
        if (not valid_timings
                or type(default_ttl_ms) is not int or default_ttl_ms <= 0
                or rotation_window_seconds < 0 or lease_seconds <= 0
                or type(max_attempts) is not int or max_attempts <= 0
                or retry_base_seconds <= 0 or retry_max_seconds < retry_base_seconds):
            raise ValidationError("Invalid event service timing configuration")
        self.secret_store, self.authorise, self.transport = secret_store, authorise, transport
        self.clock, self.receipt_verifier = clock, receipt_verifier
        self.default_ttl_ms, self.rotation_window = default_ttl_ms, rotation_window_seconds
        self.lease_seconds, self.max_attempts = lease_seconds, max_attempts
        self.retry_base, self.retry_max = retry_base_seconds, retry_max_seconds
        self._definitions: dict[str, _EventDefinition] = {}
        self._lock = threading.RLock()
        path = Path(db_path)
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        if path.is_symlink():
            raise ValidationError("Transport state path must not be a symlink")
        try:
            descriptor = os.open(path, os.O_CREAT | os.O_EXCL | os.O_RDWR, 0o600)
        except FileExistsError:
            pass
        else:
            os.close(descriptor)
        self._db = sqlite3.connect(path, isolation_level=None, timeout=5, check_same_thread=False)
        self._db.row_factory = sqlite3.Row
        self._db.execute("PRAGMA foreign_keys=ON")
        self._db.execute("PRAGMA journal_mode=WAL")
        self._db.execute("PRAGMA synchronous=FULL")
        self._db.executescript("""
          CREATE TABLE IF NOT EXISTS mcp_event_definitions (
            name TEXT PRIMARY KEY, contract_json TEXT NOT NULL);
          CREATE TABLE IF NOT EXISTS mcp_event_subscriptions (
            id TEXT PRIMARY KEY, principal TEXT NOT NULL, name TEXT NOT NULL,
            arguments_json TEXT NOT NULL, callback_url TEXT NOT NULL,
            secret_ref TEXT NOT NULL, old_keys_json TEXT NOT NULL DEFAULT '[]',
            expires_at REAL, state TEXT NOT NULL, start_seq INTEGER NOT NULL,
            version INTEGER NOT NULL, created_at REAL NOT NULL, updated_at REAL NOT NULL);
          CREATE TABLE IF NOT EXISTS mcp_event_source (
            seq INTEGER PRIMARY KEY AUTOINCREMENT, event_id TEXT UNIQUE NOT NULL,
            principal TEXT NOT NULL, name TEXT NOT NULL, timestamp TEXT NOT NULL,
            data_json TEXT NOT NULL, task_ref TEXT NOT NULL, digest TEXT NOT NULL);
          CREATE TABLE IF NOT EXISTS mcp_event_outbox (
            subscription_id TEXT NOT NULL REFERENCES mcp_event_subscriptions(id),
            event_id TEXT NOT NULL REFERENCES mcp_event_source(event_id),
            source_seq INTEGER NOT NULL, state TEXT NOT NULL, attempts INTEGER NOT NULL DEFAULT 0,
            next_attempt REAL NOT NULL, lease_token TEXT, lease_until REAL,
            http_status INTEGER, last_error TEXT, accepted_at REAL, body_bytes BLOB,
            PRIMARY KEY(subscription_id,event_id));
          CREATE INDEX IF NOT EXISTS mcp_event_due ON mcp_event_outbox(state,next_attempt,source_seq);
          CREATE TABLE IF NOT EXISTS mcp_event_attempts (
            attempt_id TEXT PRIMARY KEY, subscription_id TEXT NOT NULL,
            event_id TEXT NOT NULL, started_at REAL NOT NULL, finished_at REAL,
            http_status INTEGER, outcome TEXT NOT NULL);
          CREATE TABLE IF NOT EXISTS mcp_event_receipts (
            subscription_id TEXT NOT NULL, event_id TEXT NOT NULL, receipt_ref TEXT NOT NULL,
            principal TEXT NOT NULL, state TEXT NOT NULL, evidence_json TEXT,
            created_at REAL NOT NULL, updated_at REAL NOT NULL,
            PRIMARY KEY(subscription_id,event_id,receipt_ref),
            FOREIGN KEY(subscription_id,event_id)
              REFERENCES mcp_event_outbox(subscription_id,event_id));
        """)
        # The early body_bytes addition and destination migration are one
        # validated transaction. Unknown early schemas must remain untouched.
        try:
            self._typed_destinations()
        except BaseException:
            self._db.close()
            raise

    def _typed_destinations(self) -> None:
        """Extend this outbox without exposing native rows to an older worker.

        Webhook subscriptions retain their exact schema, IDs and signing data.
        Older workers join that table and recognise only their original states.
        Native destinations have neither a webhook subscription nor those states.
        The migration holds one SQLite writer transaction; readers and already
        claimed deliveries retain their body, attempt, lease and receipt bytes.
        """
        columns = ("subscription_id", "event_id", "source_seq", "state", "attempts",
                   "next_attempt", "lease_token", "lease_until", "http_status",
                   "last_error", "accepted_at", "body_bytes")
        metadata = [("subscription_id", "TEXT", 1, None, 1), ("event_id", "TEXT", 1, None, 2),
                    ("source_seq", "INTEGER", 1, None, 0), ("state", "TEXT", 1, None, 0),
                    ("attempts", "INTEGER", 1, "0", 0), ("next_attempt", "REAL", 1, None, 0),
                    ("lease_token", "TEXT", 0, None, 0), ("lease_until", "REAL", 0, None, 0),
                    ("http_status", "INTEGER", 0, None, 0), ("last_error", "TEXT", 0, None, 0),
                    ("accepted_at", "REAL", 0, None, 0), ("body_bytes", "BLOB", 0, None, 0)]
        normal_sql = lambda sql: "".join(sql.lower().replace('"', '').split()).rstrip(";")
        def outbox_sql(destination, body=True):
            return ("CREATE TABLE mcp_event_outbox (subscription_id TEXT NOT NULL REFERENCES " + destination + "(id),"
                    "event_id TEXT NOT NULL REFERENCES mcp_event_source(event_id),source_seq INTEGER NOT NULL,"
                    "state TEXT NOT NULL,attempts INTEGER NOT NULL DEFAULT 0,next_attempt REAL NOT NULL,"
                    "lease_token TEXT,lease_until REAL,http_status INTEGER,last_error TEXT,accepted_at REAL,"
                    + ("body_bytes BLOB," if body else "") + "PRIMARY KEY(subscription_id,event_id))")
        states = ("context_queued", "context_offering", "context_adapter_accepted",
                  "context_attached", "context_delivery_unknown", "context_target_ended",
                  "context_expired", "context_revoked", "context_superseded", "context_rejected")
        request_states = tuple("context_request_" + state for state in
            ("queued", "offering", "adapter_accepted", "response_committed", "delivery_unknown",
             "target_ended", "expired", "revoked", "superseded", "rejected"))

        def state_trigger(operation, permitted):
            allowed = ",".join("'" + state + "'" for state in permitted)
            return f"""CREATE TRIGGER IF NOT EXISTS mcp_event_destination_state_{operation.lower()}
                BEFORE {operation} ON mcp_event_outbox
                WHEN ((SELECT kind FROM mcp_event_destinations WHERE id=NEW.subscription_id)='context'
                      AND NEW.state NOT IN ({allowed}))
                  OR ((SELECT kind FROM mcp_event_destinations WHERE id=NEW.subscription_id)='webhook'
                      AND substr(NEW.state,1,8)='context_')
                BEGIN SELECT RAISE(ABORT,'event destination state mismatch'); END"""

        def normal_trigger(sql):
            # SQLite omits IF NOT EXISTS from sqlite_master. Normalise only
            # formatting/keywords; whitespace and case inside SQL literals
            # remain significant when recognising the existing owned guard.
            parts = re.split(r"('(?:''|[^'])*')", sql)
            return "".join(part if index % 2 else "".join(part.lower().split()).replace("ifnotexists", "")
                           for index, part in enumerate(parts)).rstrip(";")

        with self._lock:
            # SQLite requires this outside the transaction. It affects only this
            # connection; every other live connection keeps its FK enforcement.
            self._db.execute("PRAGMA foreign_keys=OFF")
            try:
                with self._transaction() as db:
                    actual = [(r[1], r[2].upper(), r[3], r[4], r[5]) for r in
                              db.execute("PRAGMA table_info(mcp_event_outbox)")]
                    early = actual == metadata[:-1]
                    if actual != metadata and not early:
                        raise ValidationError("Unknown event outbox schema; migration refused")
                    foreign = {(r[3], r[2], r[4], r[5], r[6], r[7]) for r in
                               db.execute("PRAGMA foreign_key_list(mcp_event_outbox)")}
                    old = {("subscription_id", "mcp_event_subscriptions", "id", "NO ACTION", "NO ACTION", "NONE"),
                           ("event_id", "mcp_event_source", "event_id", "NO ACTION", "NO ACTION", "NONE")}
                    new = {("subscription_id", "mcp_event_destinations", "id", "NO ACTION", "NO ACTION", "NONE"),
                           ("event_id", "mcp_event_source", "event_id", "NO ACTION", "NO ACTION", "NONE")}
                    if foreign not in (old, new):
                        raise ValidationError("Unknown event destination authority; migration refused")
                    destination_table = "mcp_event_subscriptions" if foreign == old else "mcp_event_destinations"
                    known_sql = {normal_sql(outbox_sql(destination_table, not early))}
                    if foreign == old and not early:
                        known_sql.add(normal_sql(outbox_sql(destination_table, False)[:-1] + ",body_bytes BLOB)"))
                    table_sql = db.execute("SELECT sql FROM sqlite_master WHERE type='table' AND name='mcp_event_outbox'").fetchone()[0]
                    if (normal_sql(table_sql) not in known_sql or early and foreign != old):
                        raise ValidationError("Unknown event outbox constraints; migration refused")
                    if early:
                        db.execute("ALTER TABLE mcp_event_outbox ADD COLUMN body_bytes BLOB")
                    db.execute("""CREATE TABLE IF NOT EXISTS mcp_event_destinations (
                        id TEXT PRIMARY KEY,
                        kind TEXT NOT NULL CHECK(kind IN ('webhook','context')),
                        webhook_subscription_id TEXT UNIQUE REFERENCES mcp_event_subscriptions(id),
                        CHECK((kind='webhook' AND webhook_subscription_id IS NOT NULL AND webhook_subscription_id=id) OR
                              (kind='context' AND webhook_subscription_id IS NULL AND
                               substr(id,1,7)='ctxdst_')))""")
                    db.execute("""INSERT OR IGNORE INTO mcp_event_destinations
                        (id,kind,webhook_subscription_id)
                        SELECT id,'webhook',id FROM mcp_event_subscriptions""")
                    db.execute("""CREATE TRIGGER IF NOT EXISTS mcp_event_webhook_destination
                        AFTER INSERT ON mcp_event_subscriptions BEGIN
                        INSERT INTO mcp_event_destinations(id,kind,webhook_subscription_id)
                        VALUES(NEW.id,'webhook',NEW.id); END""")
                    if foreign == old:
                        if db.execute("""SELECT 1 FROM sqlite_master WHERE type='trigger'
                            AND tbl_name='mcp_event_outbox'""").fetchone():
                            raise ValidationError("Unknown event outbox trigger; migration refused")
                        extra = [r[0] for r in db.execute("""SELECT name FROM sqlite_master
                            WHERE type='index' AND tbl_name='mcp_event_outbox'
                            AND sql IS NOT NULL AND name!='mcp_event_due'""")]
                        if extra:
                            raise ValidationError("Unknown event outbox index; migration refused")
                        db.execute("""CREATE TABLE mcp_event_outbox_destination_upgrade (
                            subscription_id TEXT NOT NULL REFERENCES mcp_event_destinations(id),
                            event_id TEXT NOT NULL REFERENCES mcp_event_source(event_id),
                            source_seq INTEGER NOT NULL, state TEXT NOT NULL,
                            attempts INTEGER NOT NULL DEFAULT 0, next_attempt REAL NOT NULL,
                            lease_token TEXT, lease_until REAL, http_status INTEGER,
                            last_error TEXT, accepted_at REAL, body_bytes BLOB,
                            PRIMARY KEY(subscription_id,event_id))""")
                        names = ",".join(columns)
                        db.execute(f"INSERT INTO mcp_event_outbox_destination_upgrade ({names}) "
                                   f"SELECT {names} FROM mcp_event_outbox")
                        # Never rename the old table: doing so would rewrite the
                        # receipts FK to the temporary name on current SQLite.
                        db.execute("DROP TABLE mcp_event_outbox")
                        db.execute("ALTER TABLE mcp_event_outbox_destination_upgrade RENAME TO mcp_event_outbox")
                        db.execute("CREATE INDEX mcp_event_due ON mcp_event_outbox(state,next_attempt,source_seq)")
                    for operation in ("INSERT", "UPDATE"):
                        name = "mcp_event_destination_state_" + operation.lower()
                        previous = db.execute("SELECT sql FROM sqlite_master WHERE type='trigger' AND name=?",
                                              (name,)).fetchone()
                        native = normal_trigger(state_trigger(operation, states))
                        upgraded = state_trigger(operation, states + request_states)
                        if previous is not None:
                            actual_trigger = normal_trigger(previous[0])
                            if actual_trigger not in {native, normal_trigger(upgraded)}:
                                raise ValidationError("Unknown event destination trigger; migration refused")
                            if actual_trigger == native:
                                # Upgrade both owned guards in this existing
                                # transaction. Old workers use IF NOT EXISTS,
                                # so reopening cannot downgrade these guards.
                                db.execute("DROP TRIGGER " + name)
                        db.execute(upgraded)
                    if db.execute("PRAGMA foreign_key_check").fetchone() is not None:
                        raise ValidationError("Event destination migration would break a foreign key")
            finally:
                self._db.execute("PRAGMA foreign_keys=ON")

    def close(self) -> None:
        with self._lock:
            self._db.close()

    def __enter__(self) -> EventService:
        return self

    def __exit__(self, *_: Any) -> None:
        self.close()

    @contextmanager
    def _transaction(self):
        with self._lock:
            self._db.execute("BEGIN IMMEDIATE")
            try:
                yield self._db
                self._db.execute("COMMIT")
            except BaseException:
                # SQLite can roll back a transaction itself on SQLITE_FULL.
                # Preserve that cause instead of masking it with a second
                # rollback error; also settle a failed commit if still active.
                if self._db.in_transaction:
                    self._db.execute("ROLLBACK")
                raise

    def _now(self) -> float:
        result = self.clock()
        try:
            valid = type(result) in (int, float) and math.isfinite(float(result))
        except OverflowError:
            valid = False
        if not valid:
            raise ValidationError("Clock did not supply finite Unix time")
        result = float(result)
        _iso(result)
        return result

    def _allowed(self, principal: str, name: str, args: dict[str, Any], action: str) -> bool:
        try:
            return self.authorise(principal, name, json.loads(_canonical(args)), action) is True
        except Exception:
            return False

    def _require(self, principal: str, name: str, args: dict[str, Any], action: str) -> None:
        _text(principal, "authenticated principal", 512)
        if not self._allowed(principal, name, args, action):
            raise AuthorisationError("Event operation is not authorised")

    def register_event(self, name: str, description: str, input_schema: dict[str, Any],
                       payload_schema: dict[str, Any], matcher: Callable | None = None, *,
                       matcher_revision: str | None = None) -> None:
        name, description = _text(name, "event name", 128), _text(description, "description", 4096)
        input_schema, payload_schema = _object(input_schema, "input schema"), _object(payload_schema, "payload schema")
        _validate_schema(input_schema)
        _validate_schema(payload_schema)
        if input_schema.get("type") != "object" or payload_schema.get("type") != "object":
            raise ValidationError("Event input and payload schemas must declare object type")
        if matcher is not None and not matcher_revision:
            raise ValidationError("Custom event matcher requires a stable matcher_revision")
        revision = _text(matcher_revision, "matcher revision", 128) if matcher is not None else "exact-fields-v1"
        contract = _canonical({"input": input_schema, "payload": payload_schema, "matcher": revision}).decode()
        with self._transaction() as db:
            old = db.execute("SELECT contract_json FROM mcp_event_definitions WHERE name=?", (name,)).fetchone()
            if old and old[0] != contract:
                raise ConflictError("Event contract changed; register a versioned event name")
            db.execute("INSERT OR IGNORE INTO mcp_event_definitions VALUES (?,?)", (name, contract))
        match = matcher or (lambda args, data: all(k in data and _canonical(data[k]) == _canonical(v)
                                                   for k, v in args.items()))
        self._definitions[name] = _EventDefinition(name, description, input_schema, payload_schema, match)

    def _definition(self, name: str) -> _EventDefinition:
        if name not in self._definitions:
            raise ValidationError("Event definition is not registered in this process")
        return self._definitions[name]

    def list_events(self, principal: str, cursor: str | None = None, *, page_size: int = 100) -> dict[str, Any]:
        _text(principal, "authenticated principal", 512)
        if type(page_size) is not int or page_size <= 0:
            raise ValidationError("Invalid page size")
        if cursor is not None:
            _text(cursor, "catalog cursor", 128)
        selected = [definition for name, definition in sorted(self._definitions.items())
                    if (cursor is None or name > cursor) and self._allowed(principal, name, {}, "discover")]
        events = [{"name": e.name, "description": e.description, "delivery": ["webhook"],
                   "inputSchema": e.input_schema, "payloadSchema": e.payload_schema} for e in selected[:page_size]]
        result = {"events": json.loads(_canonical(events))}
        if len(selected) > page_size:
            result["nextCursor"] = selected[page_size - 1].name
        return result

    @staticmethod
    def _identity(principal: str, name: str, args: dict[str, Any], url: str) -> str:
        return "sub_" + hashlib.sha256(_canonical([principal, name, args, url])).hexdigest()

    def _headers(self, event_id: str, body: bytes, subscription_id: str, keys: list[bytes]) -> dict[str, str]:
        timestamp = str(int(self._now()))
        signed = event_id.encode() + b"." + timestamp.encode() + b"." + body
        signatures = ["v1," + base64.b64encode(hmac.digest(key, signed, "sha256")).decode() for key in keys]
        return {"Content-Type": "application/json", "webhook-id": event_id,
                "webhook-timestamp": timestamp, "webhook-signature": " ".join(signatures),
                "X-MCP-Subscription-Id": subscription_id}

    def _verify_callback(self, url: str, key: bytes, subscription_id: str) -> None:
        challenge = secrets.token_urlsafe(32)
        body = _canonical({"type": "verification", "challenge": challenge})
        headers = self._headers("verification_" + secrets.token_hex(16), body, subscription_id, [key])
        try:
            status, response = self.transport.post(url, body, headers)
        except Exception:
            raise CallbackEndpointError("transport_failed") from None
        if type(status) is not int or not 200 <= status < 300:
            raise CallbackEndpointError("http_rejected")
        try:
            if not isinstance(response, bytes) or len(response) > 8192:
                raise ValueError
            received = json.loads(response)["challenge"]
            if not isinstance(received, str) or not hmac.compare_digest(received, challenge):
                raise ValueError
        except (ValueError, KeyError, TypeError, UnicodeError):
            raise CallbackEndpointError("challenge_failed") from None

    def _latest(self, db: sqlite3.Connection) -> int:
        return db.execute("SELECT COALESCE(MAX(seq),0) FROM mcp_event_source").fetchone()[0]

    def _checkpoint(self, db: sqlite3.Connection, subscription_id: str) -> int:
        pending = db.execute("""SELECT MIN(source_seq) FROM mcp_event_outbox
            WHERE subscription_id=? AND state!='accepted'""", (subscription_id,)).fetchone()[0]
        latest = self._latest(db)
        return latest if pending is None else min(latest, pending - 1)

    def _enqueue_history(self, db: sqlite3.Connection, sub: Mapping[str, Any], after: int, now: float) -> None:
        definition = self._definition(sub["name"])
        args = json.loads(sub["arguments_json"])
        for event in db.execute("SELECT * FROM mcp_event_source WHERE name=? AND seq>? ORDER BY seq",
                                (sub["name"], after)).fetchall():
            try:
                matches = definition.matcher(args, json.loads(event["data_json"])) is True
            except Exception:
                raise ValidationError("Event filter failed") from None
            if matches:
                db.execute("""INSERT OR IGNORE INTO mcp_event_outbox
                  (subscription_id,event_id,source_seq,state,next_attempt) VALUES (?,?,?,'pending',?)""",
                           (sub["id"], event["event_id"], event["seq"], now))

    def subscribe(self, principal: str, name: str, args: dict[str, Any], delivery: dict[str, Any],
                  cursor: str | None = None, ttl_ms: Any = _UNSET) -> dict[str, Any]:
        definition = self._definition(name)
        args = _object(args, "subscription arguments")
        _validate(args, definition.input_schema)
        self._require(principal, name, args, "subscribe")
        if not isinstance(delivery, dict) or delivery.get("mode") != "webhook":
            raise ValidationError("Webhook delivery is required")
        url, key = _url(delivery.get("url")), _decode_secret(delivery.get("secret"))
        if ttl_ms is _UNSET:
            ttl_ms = self.default_ttl_ms
        if ttl_ms is not None and (type(ttl_ms) is not int or ttl_ms <= 0):
            raise ValidationError("Subscription TTL must be positive milliseconds or null")
        try:
            ttl_seconds = None if ttl_ms is None else ttl_ms / 1000
        except OverflowError:
            raise ValidationError("Subscription TTL exceeds the supported time range") from None
        if ttl_seconds is not None:
            _iso(self._now() + ttl_seconds)
        subscription_id = self._identity(principal, name, args, url)
        with self._lock:
            previous = self._db.execute("SELECT * FROM mcp_event_subscriptions WHERE id=?", (subscription_id,)).fetchone()
            latest = self._latest(self._db)
        after = (_read_cursor(cursor, name, latest) if cursor is not None else
                 (previous["start_seq"] if previous and previous["state"] != "unsubscribed" else latest))
        # Network work is outside the SQLite transaction. A failed refresh keeps
        # the previous valid subscription and key intact.
        self._verify_callback(url, key, subscription_id)
        self._require(principal, name, args, "subscribe")
        now = self._now()
        expires = None if ttl_seconds is None else now + ttl_seconds
        refresh_before = None if expires is None else _iso(expires)
        try:
            reference = self.secret_store.put(key)
            if (not isinstance(reference, str) or not reference or reference == delivery["secret"]
                    or reference == base64.b64encode(key).decode()):
                raise ValueError
        except Exception:
            raise EventError("Secret store could not persist an opaque signing-key reference") from None
        stale_refs: list[str] = []
        committed = False
        try:
            with self._transaction() as db:
                current = db.execute("SELECT * FROM mcp_event_subscriptions WHERE id=?", (subscription_id,)).fetchone()
                if ((current is None) != (previous is None)
                        or current and current["version"] != previous["version"]):
                    raise ConflictError("Subscription changed during callback verification; retry from current state")
                old_keys = []
                if current:
                    for old in json.loads(current["old_keys_json"]):
                        if old["expires_at"] > now:
                            old_keys.append(old)
                        else:
                            stale_refs.append(old["ref"])
                    if current["secret_ref"] != reference:
                        if self.rotation_window:
                            old_keys.append({"ref": current["secret_ref"], "expires_at": now + self.rotation_window})
                        else:
                            stale_refs.append(current["secret_ref"])
                    version, created = current["version"] + 1, current["created_at"]
                    start = min(current["start_seq"], after) if current["state"] != "unsubscribed" else after
                else:
                    version, created, start = 1, now, after
                db.execute("""INSERT INTO mcp_event_subscriptions
                  (id,principal,name,arguments_json,callback_url,secret_ref,old_keys_json,
                   expires_at,state,start_seq,version,created_at,updated_at)
                  VALUES (?,?,?,?,?,?,?,?,'active',?,?,?,?)
                  ON CONFLICT(id) DO UPDATE SET secret_ref=excluded.secret_ref,
                   old_keys_json=excluded.old_keys_json,expires_at=excluded.expires_at,state='active',
                   start_seq=excluded.start_seq,version=excluded.version,updated_at=excluded.updated_at""",
                           (subscription_id, principal, name, _canonical(args).decode(), url, reference,
                            _canonical(old_keys).decode(), expires, start, version, created, now))
                sub = db.execute("SELECT * FROM mcp_event_subscriptions WHERE id=?", (subscription_id,)).fetchone()
                self._enqueue_history(db, sub, after, now)
                checkpoint = self._checkpoint(db, subscription_id)
                # Vault persistence and replay preparation can outlive a grant.
                # Admit the durable change against current policy immediately
                # before commit. Failure rolls back the exact previous row and
                # the existing finally path retires only this attempt's key.
                self._require(principal, name, args, "subscribe")
            committed = True
        finally:
            if not committed:
                self._delete_secret(reference)
        for stale in stale_refs:
            if stale != reference:
                self._delete_secret(stale)
        return {"id": subscription_id, "refreshBefore": refresh_before,
                "cursor": _cursor(name, checkpoint), "truncated": False}

    def _delete_secret(self, reference: str) -> None:
        # Failed deletion must not reveal credentials or cause a committed
        # subscription to be reported as uncommitted. The vault owns GC/auditing.
        try:
            self.secret_store.delete(reference)
        except Exception:
            pass

    def unsubscribe(self, principal: str, name: str, args: dict[str, Any], delivery: dict[str, Any]) -> dict[str, Any]:
        args = _object(args, "subscription arguments")
        self._require(principal, name, args, "unsubscribe")
        if not isinstance(delivery, dict) or delivery.get("mode") != "webhook":
            raise ValidationError("Webhook delivery is required")
        subscription_id = self._identity(principal, name, args, _url(delivery.get("url")))
        with self._transaction() as db:
            sub = db.execute("SELECT * FROM mcp_event_subscriptions WHERE id=?", (subscription_id,)).fetchone()
            if sub:
                db.execute("""UPDATE mcp_event_subscriptions SET state='unsubscribed',version=version+1,
                    updated_at=? WHERE id=?""", (self._now(), subscription_id))
                db.execute("""UPDATE mcp_event_outbox SET state='cancelled',last_error='unsubscribed',
                    lease_token=NULL,lease_until=NULL WHERE subscription_id=?
                    AND state IN ('pending','retry','inflight')""", (subscription_id,))
            # The writer wait can outlive the grant that admitted this call.
            self._require(principal, name, args, "unsubscribe")
        # Retain vault refs for in-flight signing and explicit future refresh.
        # No delivery is admitted for an unsubscribed record.
        return {}

    def publish(self, principal: str, name: str, data: dict[str, Any], task_ref: str, *,
                event_id: str | None = None, timestamp: str | None = None) -> dict[str, Any]:
        definition = self._definition(name)
        data, task_ref = _object(data, "event payload"), _text(task_ref, "foreign task reference")
        _validate(data, definition.payload_schema)
        self._require(principal, name, {"data": data, "task_ref": task_ref}, "publish")
        event_id = _text(event_id, "event ID", 200) if event_id is not None else "evt_" + secrets.token_hex(16)
        if any(c not in "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.:-" for c in event_id):
            raise ValidationError("Event ID must be safe for HTTP headers")
        now = self._now()
        with self._transaction() as db:
            old = db.execute("SELECT * FROM mcp_event_source WHERE event_id=?", (event_id,)).fetchone()
            when = _timestamp(timestamp) if timestamp is not None else (old["timestamp"] if old else _iso(now))
            semantic = {"principal": principal, "name": name, "timestamp": when, "data": data, "task_ref": task_ref}
            digest = hashlib.sha256(_canonical(semantic)).hexdigest()
            if old:
                if old["digest"] != digest:
                    raise ConflictError("Event ID already identifies different event content")
                self._require(principal, name, {"data": data, "task_ref": task_ref}, "publish")
                return {"eventId": event_id, "sequence": old["seq"], "duplicate": True}
            envelope = {"eventId": event_id, "name": name, "timestamp": when, "data": data,
                        "cursor": _cursor(name, 9_223_372_036_854_775_807)}
            if len(_canonical(envelope)) > MAX_EVENT_BYTES:
                raise ValidationError("Event body exceeds the 256 KiB receiver limit")
            inserted = db.execute("""INSERT INTO mcp_event_source
                (event_id,principal,name,timestamp,data_json,task_ref,digest) VALUES (?,?,?,?,?,?,?)""",
                                  (event_id, principal, name, when, _canonical(data).decode(), task_ref, digest))
            sequence = inserted.lastrowid
            for sub in db.execute("""SELECT * FROM mcp_event_subscriptions WHERE name=? AND state='active'
                AND (expires_at IS NULL OR expires_at>?)""", (name, now)).fetchall():
                try:
                    matches = definition.matcher(json.loads(sub["arguments_json"]), data) is True
                except Exception:
                    raise ValidationError("Event filter failed") from None
                if matches:
                    db.execute("""INSERT INTO mcp_event_outbox
                       (subscription_id,event_id,source_seq,state,next_attempt) VALUES (?,?,?,'pending',?)""",
                               (sub["id"], event_id, sequence, now))
            # Writer contention and filter callbacks can outlive admission.
            self._require(principal, name, {"data": data, "task_ref": task_ref}, "publish")
        return {"eventId": event_id, "sequence": sequence, "duplicate": False}

    def _claim(self, now: float) -> dict[str, Any] | None:
        with self._transaction() as db:
            db.execute("""UPDATE mcp_event_subscriptions SET state='expired',version=version+1,updated_at=?
                WHERE state='active' AND expires_at IS NOT NULL AND expires_at<=?""", (now, now))
            # An uncertain process death consumes its claimed attempt. Repeated
            # deaths must not bypass the same finite retry budget as HTTP errors.
            exhausted = db.execute("""SELECT subscription_id,event_id,lease_token
                FROM mcp_event_outbox WHERE attempts>=?
                  AND ((state='inflight' AND lease_until<=?) OR state IN ('pending','retry'))""",
                                   (self.max_attempts, now)).fetchall()
            for old in exhausted:
                if old["lease_token"]:
                    db.execute("""UPDATE mcp_event_attempts
                        SET outcome='lease_expired_retry_exhausted',finished_at=?
                        WHERE attempt_id=? AND finished_at IS NULL""", (now, old["lease_token"]))
                db.execute("""UPDATE mcp_event_outbox SET state='failed',last_error='retry_exhausted',
                    lease_token=NULL,lease_until=NULL WHERE subscription_id=? AND event_id=?""",
                           (old["subscription_id"], old["event_id"]))
            item = db.execute("""SELECT o.*,s.principal,s.name,s.arguments_json,s.callback_url,
                s.secret_ref,s.old_keys_json,s.expires_at,e.timestamp,e.data_json,e.task_ref
                FROM mcp_event_outbox o JOIN mcp_event_subscriptions s ON s.id=o.subscription_id
                JOIN mcp_event_source e ON e.event_id=o.event_id
                WHERE s.state='active' AND (s.expires_at IS NULL OR s.expires_at>?)
                  AND ((o.state IN ('pending','retry') AND o.next_attempt<=?)
                       OR (o.state='inflight' AND o.lease_until<=?))
                ORDER BY o.source_seq,o.subscription_id LIMIT 1""", (now, now, now)).fetchone()
            if item is None:
                return None
            item = dict(item)
            token = secrets.token_hex(16)
            if item["lease_token"]:
                db.execute("""UPDATE mcp_event_attempts SET outcome='lease_expired',finished_at=?
                   WHERE attempt_id=? AND finished_at IS NULL""", (now, item["lease_token"]))
            # Freeze exact wire bytes once. Recomputed replay cursors on retry
            # would otherwise change the body under a stable logical event ID.
            body = item["body_bytes"]
            if body is None:
                body = _canonical({"eventId": item["event_id"], "name": item["name"],
                                   "timestamp": item["timestamp"], "data": json.loads(item["data_json"]),
                                   "cursor": _cursor(item["name"], self._checkpoint(db, item["subscription_id"]))})
            db.execute("""UPDATE mcp_event_outbox SET state='inflight',attempts=attempts+1,
                lease_token=?,lease_until=?,body_bytes=? WHERE subscription_id=? AND event_id=?""",
                       (token, now + self.lease_seconds, body, item["subscription_id"], item["event_id"]))
            db.execute("INSERT INTO mcp_event_attempts VALUES (?,?,?,?,NULL,NULL,'inflight')",
                       (token, item["subscription_id"], item["event_id"], now))
            item.update(lease_token=token, attempts=item["attempts"] + 1, body_bytes=body)
            return item

    def _finish(self, item: dict[str, Any], state: str, status: int | None, error: str | None,
                *, revoke: bool = False) -> dict[str, Any]:
        now = self._now()
        delay = min(self.retry_max, self.retry_base * (2 ** min(item["attempts"] - 1, 30)))
        if state == "retry" and item["attempts"] >= self.max_attempts:
            state, error = "failed", "retry_exhausted"
        with self._transaction() as db:
            db.execute("""UPDATE mcp_event_attempts SET finished_at=?,http_status=?,outcome=?
                WHERE attempt_id=?""", (now, status, error or state, item["lease_token"]))
            changed = db.execute("""UPDATE mcp_event_outbox SET state=?,next_attempt=?,http_status=?,
                last_error=?,accepted_at=?,lease_token=NULL,lease_until=NULL
                WHERE subscription_id=? AND event_id=? AND lease_token=?""",
                                 (state, now + delay, status, error, now if state == "accepted" else None,
                                  item["subscription_id"], item["event_id"], item["lease_token"])).rowcount
            if revoke and changed:
                db.execute("""UPDATE mcp_event_subscriptions SET state='revoked',version=version+1,updated_at=?
                   WHERE id=?""", (now, item["subscription_id"]))
        return {"subscription_id": item["subscription_id"], "event_id": item["event_id"],
                "transport_state": state if changed else "claim_superseded", "http_status": status,
                "error": error}

    def deliver_due(self, limit: int = 100) -> list[dict[str, Any]]:
        if type(limit) is not int or limit <= 0:
            raise ValidationError("Invalid delivery batch size")
        results = []
        for _ in range(limit):
            item = self._claim(self._now())
            if item is None:
                break
            args, data = json.loads(item["arguments_json"]), json.loads(item["data_json"])
            if not self._allowed(item["principal"], item["name"],
                                 {"filters": args, "event_id": item["event_id"],
                                  "task_ref": item["task_ref"], "data": data}, "deliver"):
                results.append(self._finish(item, "pending", None, "authorisation_revoked", revoke=True))
                continue
            try:
                definition = self._definition(item["name"])
                _validate(args, definition.input_schema)
                _validate(data, definition.payload_schema)
                keys = [self.secret_store.get(item["secret_ref"])]
                for old in json.loads(item["old_keys_json"]):
                    if old["expires_at"] > self._now():
                        keys.append(self.secret_store.get(old["ref"]))
                if any(not isinstance(k, bytes) or not 24 <= len(k) <= 64 for k in keys):
                    raise ValueError
            except Exception:
                results.append(self._finish(item, "retry", None, "configuration_or_secret_unavailable"))
                continue
            # The persisted payload cursor is conservative; identical bytes are
            # re-signed on retry, including after an uncertain process death.
            body = item["body_bytes"]
            if len(body) > MAX_EVENT_BYTES:
                results.append(self._finish(item, "failed", 413, "payload_too_large"))
                continue
            headers = self._headers(item["event_id"], body, item["subscription_id"], keys)
            # Reconcile cancellation/expiry/revocation immediately before send.
            with self._lock:
                active = self._db.execute("""SELECT 1 FROM mcp_event_outbox o
                    JOIN mcp_event_subscriptions s ON s.id=o.subscription_id
                    WHERE o.lease_token=? AND o.state='inflight' AND s.state='active'
                      AND (s.expires_at IS NULL OR s.expires_at>?)""",
                                          (item["lease_token"], self._now())).fetchone()
            if not active:
                results.append(self._finish(item, "pending", None, "subscription_inactive"))
                continue
            if not self._allowed(item["principal"], item["name"],
                                 {"filters": args, "event_id": item["event_id"],
                                  "task_ref": item["task_ref"], "data": data}, "deliver"):
                results.append(self._finish(item, "pending", None, "authorisation_revoked", revoke=True))
                continue
            try:
                status, _response = self.transport.post(item["callback_url"], body, headers)
                if type(status) is not int or not 100 <= status <= 599:
                    raise ValueError
            except Exception:
                results.append(self._finish(item, "retry", None, "transport_uncertain"))
                continue
            if 200 <= status < 300:
                results.append(self._finish(item, "accepted", status, None))
            elif status in (410, 413):
                results.append(self._finish(item, "failed", status, "receiver_gone" if status == 410 else "receiver_payload_rejected"))
            elif status in (408, 425, 429) or status >= 500:
                results.append(self._finish(item, "retry", status, "transient_http_failure"))
            else:
                results.append(self._finish(item, "failed", status, "permanent_http_failure"))
        return results

    def _owned_delivery(self, principal: str, event_id: str, subscription_id: str, action: str,
                        receipt_ref: str | None = None) -> sqlite3.Row:
        with self._lock:
            row = self._db.execute("""SELECT o.*,s.principal,s.name,e.task_ref FROM mcp_event_outbox o
                JOIN mcp_event_subscriptions s ON s.id=o.subscription_id
                JOIN mcp_event_source e ON e.event_id=o.event_id
                WHERE o.subscription_id=? AND o.event_id=?""", (subscription_id, event_id)).fetchone()
        if row is None or row["principal"] != principal:
            raise AuthorisationError("Delivery is not visible to the authenticated principal")
        context = {"subscription_id": subscription_id, "event_id": event_id, "task_ref": row["task_ref"]}
        if receipt_ref is not None:
            context["receipt_ref"] = receipt_ref
        self._require(principal, row["name"], context, action)
        return row

    def acknowledge_execution(self, principal: str, event_id: str, subscription_id: str,
                              receipt_ref: str) -> dict[str, Any]:
        receipt_ref = _text(receipt_ref, "consumer receipt reference")
        row = self._owned_delivery(principal, event_id, subscription_id, "ack", receipt_ref)
        state, encoded = "consumer_reported", None
        if self.receipt_verifier is not None:
            try:
                evidence = self.receipt_verifier(principal, event_id, subscription_id, row["task_ref"], receipt_ref)
                if evidence is not None:
                    if (not isinstance(evidence, EffectEvidence) or evidence.event_id != event_id
                            or evidence.subscription_id != subscription_id or evidence.task_ref != row["task_ref"]
                            or len(evidence.observed_sha256) != 64
                            or any(c not in "0123456789abcdef" for c in evidence.observed_sha256)
                            or type(evidence.completion_verified) is not bool):
                        raise ValueError
                    _text(evidence.immutable_receipt_ref, "immutable receipt reference")
                    _text(evidence.operation_ref, "operation reference")
                    _timestamp(evidence.observed_at)
                    encoded = _canonical(asdict(evidence)).decode()
                    state = "completed" if evidence.completion_verified else "effect_observed"
            except Exception:
                state, encoded = "consumer_reported", None
        now = self._now()
        with self._transaction() as db:
            old = db.execute("""SELECT * FROM mcp_event_receipts
                WHERE subscription_id=? AND event_id=? AND receipt_ref=?""",
                             (subscription_id, event_id, receipt_ref)).fetchone()
            if old and old["evidence_json"] and encoded and old["evidence_json"] != encoded:
                raise ConflictError("Immutable effect evidence changed")
            if old and old["evidence_json"]:
                state, encoded = old["state"], old["evidence_json"]
            db.execute("""INSERT INTO mcp_event_receipts VALUES (?,?,?,?,?,?,?,?)
                ON CONFLICT(subscription_id,event_id,receipt_ref) DO UPDATE SET
                state=excluded.state,evidence_json=excluded.evidence_json,updated_at=excluded.updated_at""",
                       (subscription_id, event_id, receipt_ref, principal, state, encoded,
                        old["created_at"] if old else now, now))
            self._owned_delivery(principal, event_id, subscription_id, "ack", receipt_ref)
        return {"event_id": event_id, "subscription_id": subscription_id, "consumption_state": state}

    def delivery_status(self, principal: str, event_id: str, subscription_id: str) -> dict[str, Any]:
        row = self._owned_delivery(principal, event_id, subscription_id, "inspect")
        with self._lock:
            receipts = self._db.execute("""SELECT receipt_ref,state,evidence_json FROM mcp_event_receipts
                WHERE subscription_id=? AND event_id=? ORDER BY created_at,receipt_ref""",
                                        (subscription_id, event_id)).fetchall()
        rank = {"unobserved": 0, "consumer_reported": 1, "effect_observed": 2, "completed": 3}
        state = max((r["state"] for r in receipts), key=lambda s: rank[s], default="unobserved")
        return {"event_id": event_id, "subscription_id": subscription_id, "task_ref": row["task_ref"],
                "transport": {"state": row["state"], "attempts": row["attempts"],
                              "http_status": row["http_status"], "last_error": row["last_error"],
                              "accepted_at": row["accepted_at"]},
                "consumption": {"state": state, "receipts": [
                    {"receipt_ref": r["receipt_ref"], "state": r["state"],
                     "evidence": json.loads(r["evidence_json"]) if r["evidence_json"] else None}
                    for r in receipts]}}
