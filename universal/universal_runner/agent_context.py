"""Exact-turn context delivery owned by the existing EventService.

No listener, task authority, model invocation or second inbox lives here. Public
requests contain fences, not identities or executable adapters. The host object
is supplied by trusted composition. Its offer must atomically check the pinned
receiver turn at context commit; reconcile independently reads that receiver's
durable evidence. A transport reply alone never proves attachment.
"""
from __future__ import annotations

import hashlib
import json
import re
import secrets
import sqlite3
from datetime import datetime
from typing import Any, Protocol
from urllib.parse import urlsplit

from .events import (AuthorisationError, ConflictError, EventError, EventService,
                     MAX_EVENT_BYTES, ValidationError, _canonical, _iso, _object,
                     _text, _timestamp)


PROTOCOL = "runner.context-notify/v1"
EVENT_NAME = "runner.context.message.v1"
REQUEST_EVENT_NAME = "runner.context.request.message.v1"
LIVE_STATES = {"queued", "offering", "adapter_accepted", "delivery_unknown"}
MECHANISMS = {"native_append": "native_runtime_safe_point",
              "next_model_boundary": "next_model_request",
              "next_runner_result": "next_runner_result"}
TARGET_FIELDS = {"binding_id", "binding_revision", "expected_owner_generation",
                 "expected_execution_id", "expected_turn_id"}
RECIPIENT_FIELDS = {"lane_id", "task_id", "owner_id", "owner_generation", "execution_id",
                    "runtime_kind", "native_session_id", "native_turn_id", "identity_evidence_ref"}
IDENTITY_FIELDS = {"native_session_id", "native_turn_id", "execution_id", "owner_generation"}
REQUEST_TARGET_FIELDS = (TARGET_FIELDS - {"expected_turn_id"}) | {"fence_kind", "expected_request_id"}
REQUEST_RECIPIENT_FIELDS = (RECIPIENT_FIELDS - {"native_session_id", "native_turn_id"}) | {"connection_id", "request_id"}
REQUEST_IDENTITY_FIELDS = {"connection_id", "request_id", "execution_id", "owner_generation"}
_RFC3339 = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}[Tt][0-9]{2}:[0-9]{2}:[0-9]{2}"
                      r"(?:\.[0-9]+)?(?:[Zz]|[+-](?:[01][0-9]|2[0-3]):[0-5][0-9])")
CONTEXT_INPUT_SCHEMA = {"type": "object", "additionalProperties": False,
                        "required": sorted(TARGET_FIELDS), "properties": {
                            key: ({"type": "integer", "minimum": 0} if key == "binding_revision"
                                  else {"type": "string", "minLength": 1}) for key in sorted(TARGET_FIELDS)}}
REQUEST_CONTEXT_INPUT_SCHEMA = {"type": "object", "additionalProperties": False,
                               "required": sorted(REQUEST_TARGET_FIELDS), "properties": {
                                   key: ({"type": "integer", "minimum": 0} if key == "binding_revision"
                                         else {"const": "runner_request"} if key == "fence_kind"
                                         else {"type": "string", "minLength": 1})
                                   for key in sorted(REQUEST_TARGET_FIELDS)}}
CONTEXT_PAYLOAD_SCHEMA = {"type": "object"}


class ContextHost(Protocol):
    """Private, non-serialisable host port; never constructed from tool JSON.

    Finite operations are resolve_targets, inspect_binding, offer and reconcile.
    The owner validates caller scope on every exchange. inspect_binding resolves
    the actual commission, exact user source when applicable, recipient identity
    and qualified adapter. reconcile returns independent immutable receiver
    records, not a model acknowledgement or an echo of this request.
    A no-effect result requires an immutable receiver-side retirement fence:
    every delayed or paused offer for that exact attempt must check it in the
    same transaction as the full session/turn/execution/owner commit fence,
    or the connection/request/execution/owner response-freeze fence. A frozen
    Runner response is response_committed, never proof of model attachment.
    Absence of an item, a timeout or a failed preflight is not that proof.
    """

    def exchange(self, operation: str, request: dict[str, Any]) -> dict[str, Any]: ...


class ContextHostUnavailable(EventError):
    pass


class _SubjectHost:
    """The host is the actor; this retained sender is the subject, not a login."""
    def __init__(self, host, subject):
        self.host, self.subject = host, subject

    def exchange(self, operation, request):
        if self.host is None:
            raise ContextHostUnavailable("Context receiver is not bound")
        return self.host.exchange(operation, {**request, "subject": self.subject})


class _Refusal(Exception):
    def __init__(self, code: str):
        self.code = code


def _fields(value, required, optional=()):
    if type(value) is not dict or not set(required) <= set(value) or set(value) - set(required) - set(optional):
        raise ValidationError("Invalid context fields")
    return value


def _identifier(value):
    if not isinstance(value, str) or re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,199}", value) is None:
        raise ValidationError("Invalid context message identifier")
    return value


def _hash(value):
    return hashlib.sha256(_canonical(value)).hexdigest()


def _context_timestamp(value):
    # The public context contract uses RFC3339, while the existing Events
    # parser also accepts broader ISO forms. Keep that legacy parser unchanged.
    if not isinstance(value, str) or _RFC3339.fullmatch(value) is None:
        raise ValidationError("Context timestamp must use RFC3339 syntax")
    # Validate calendar/time semantics on a copy. Lower-case t/z are permitted
    # by RFC3339; the original request/evidence string is never rewritten.
    return _timestamp(value.upper())


def _target(value):
    fields = REQUEST_TARGET_FIELDS if type(value) is dict and "fence_kind" in value else TARGET_FIELDS
    _fields(value, fields)
    if "fence_kind" in value and value["fence_kind"] != "runner_request":
        raise ValidationError("Invalid context request fence kind")
    if type(value["binding_revision"]) is not int or value["binding_revision"] < 0:
        raise ValidationError("Invalid context binding revision")
    for key in fields - {"binding_revision"}:
        _text(value[key], key)
    return value


def _request_fence(target):
    return target.get("fence_kind") == "runner_request"


def _identity_fields(target):
    return REQUEST_IDENTITY_FIELDS if _request_fence(target) else IDENTITY_FIELDS


def _recipient_stream(binding):
    # A native model turn and a pending Runner response cannot alias, even if
    # their provider-independent execution and owner labels happen to match.
    recipient = binding["recipient"]
    fields = sorted({"owner_id", "runtime_kind", *_identity_fields(binding["target"])})
    return (_request_fence(binding["target"]), *(recipient[key] for key in fields))


def _event_name(target):
    return REQUEST_EVENT_NAME if _request_fence(target) else EVENT_NAME


def _outbox_state(target, state):
    # Earlier native-only context workers select a finite context_* state set.
    # They must never inspect a request recipient as a native session/turn.
    return ("context_request_" if _request_fence(target) else "context_") + state


def validate_notify(value):
    """The prepared v1 request contract, including cross-field conditions."""
    request = _object(value, "context request")
    _fields(request, {"protocol", "message_id", "target", "content", "origin", "delivery"},
            {"supersedes_message_id"})
    if request["protocol"] != PROTOCOL:
        raise ValidationError("Unsupported context protocol")
    _identifier(request["message_id"])
    _target(request["target"])
    content = _fields(request["content"], {"kind", "text", "references"}, {"human_source_ref"})
    if content["kind"] not in {"agent_information", "relayed_user_instruction"}:
        raise ValidationError("Invalid context content kind")
    if not isinstance(content["text"], str) or not content["text"]:
        raise ValidationError("Context text is required")
    # Text is preserved exactly, including newlines and Unicode. Byte limits
    # apply to the complete attributed payload below, never character slices.
    if not isinstance(content["references"], list):
        raise ValidationError("Invalid context references")
    seen = set()
    for ref in content["references"]:
        _fields(ref, {"uri"}, {"sha256"})
        uri = _text(ref["uri"], "reference URI", 8192)
        if not urlsplit(uri).scheme:
            raise ValidationError("Absolute reference URI required")
        if "sha256" in ref and (not isinstance(ref["sha256"], str)
                                or re.fullmatch(r"[a-f0-9]{64}", ref["sha256"]) is None):
            raise ValidationError("Invalid reference digest")
        encoded = _canonical(ref)
        if encoded in seen:
            raise ValidationError("Duplicate context reference")
        seen.add(encoded)
    if content["kind"] == "relayed_user_instruction" and "human_source_ref" not in content:
        raise ValidationError("Relayed instruction requires its human source")
    if "human_source_ref" in content:
        _text(content["human_source_ref"], "human source reference")
    origin = _fields(request["origin"], {"commission_ref"}, {"causal_message_id"})
    _text(origin["commission_ref"], "commission reference")
    if "causal_message_id" in origin:
        _identifier(origin["causal_message_id"])
    delivery = _fields(request["delivery"], {"requirement", "mechanism", "on_target_end"}, {"expires_at"})
    if (delivery["requirement"] != "same_active_turn" or delivery["on_target_end"] != "fail"
            or delivery["mechanism"] not in {*MECHANISMS, "best_qualified"}):
        raise ValidationError("Context delivery must preserve the same active turn")
    if (_request_fence(request["target"])
            and delivery["mechanism"] not in {"next_runner_result", "best_qualified"}):
        raise ValidationError("A Runner request fence requires its own pending response")
    if "expires_at" in delivery:
        _context_timestamp(delivery["expires_at"])
    if "supersedes_message_id" in request:
        _identifier(request["supersedes_message_id"])
        if request["supersedes_message_id"] == request["message_id"]:
            raise ValidationError("A context message cannot supersede itself")
    return request


def _binding(value):
    value = _object(value, "host context binding")
    _fields(value, {"target", "recipient", "adapter_id", "mechanism", "capability_ref",
                    "capability_revision", "qualification_ref", "max_payload_bytes",
                    "commit_fence", "no_new_turn"}, {"project_ref"})
    _target(value["target"])
    request_fence = _request_fence(value["target"])
    fields = REQUEST_RECIPIENT_FIELDS if request_fence else RECIPIENT_FIELDS
    recipient = _fields(value["recipient"], fields)
    for key in fields:
        _text(recipient[key], key)
    for a, b in (("owner_generation", "expected_owner_generation"),
                 ("execution_id", "expected_execution_id"),
                 ("request_id", "expected_request_id") if request_fence else ("native_turn_id", "expected_turn_id")):
        if recipient[a] != value["target"][b]:
            raise ValidationError("Host binding identity disagrees with its fence")
    for key in ("adapter_id", "capability_ref", "qualification_ref"):
        _text(value[key], key)
    if "project_ref" in value:
        _text(value["project_ref"], "project reference")
    if (value["mechanism"] not in MECHANISMS or value["commit_fence"] is not True
            or (request_fence and value["mechanism"] != "next_runner_result")
            or value["no_new_turn"] is not True
            or type(value["capability_revision"]) is not int or value["capability_revision"] < 0
            or type(value["max_payload_bytes"]) is not int or value["max_payload_bytes"] <= 0):
        raise ValidationError("Host binding lacks qualified same-turn delivery")
    return value


class ContextDelivery:
    def __init__(self, service: EventService, host: ContextHost | None, *, auto_offer: bool = True,
                 recovery_guard=None):
        self.service, self.host, self.auto_offer = service, host, auto_offer
        self.recovery_guard = recovery_guard
        # Metadata only: immutable source, lifecycle, attempts and receipts stay
        # in EventService's existing tables. No external task table is touched.
        with service._transaction() as db:
            db.execute("""CREATE TABLE IF NOT EXISTS mcp_context_bindings (
                destination_id TEXT PRIMARY KEY REFERENCES mcp_event_destinations(id),
                binding_json TEXT NOT NULL)""")
            db.execute("""CREATE TABLE IF NOT EXISTS mcp_context_requests (
                principal TEXT NOT NULL, message_id TEXT NOT NULL,
                event_id TEXT NOT NULL UNIQUE REFERENCES mcp_event_source(event_id),
                destination_id TEXT NOT NULL REFERENCES mcp_event_destinations(id),
                request_sha256 TEXT NOT NULL, PRIMARY KEY(principal,message_id))""")
        service.register_event(EVENT_NAME, "Information for one qualified active agent turn",
                               CONTEXT_INPUT_SCHEMA, CONTEXT_PAYLOAD_SCHEMA)
        # A separate definition preserves the immutable native v1 contract and
        # allows old workers to reopen this same canonical Events database.
        service.register_event(REQUEST_EVENT_NAME, "Information for one qualified pending Runner request",
                               REQUEST_CONTEXT_INPUT_SCHEMA, CONTEXT_PAYLOAD_SCHEMA)

    def _call(self, operation, request):
        if self.host is None:
            raise ContextHostUnavailable("Context receiver is not bound")
        return _object(self.host.exchange(operation, json.loads(_canonical(request))), "context host result")

    def _guard(self, principal, params, action):
        if self.recovery_guard is not None:
            # Private host recovery may record a proved revocation even when the
            # sender can no longer send. Receiver inspection still validates the
            # original subject before any new offer, including at context commit.
            return self.recovery_guard()
        self.service._require(principal, EVENT_NAME, params, action)

    def drain(self, host_principal, params):
        """Private existing-owner cadence. No new scheduler or caller polling."""
        params = _object(params, "context drain")
        _fields(params, {"limit"})
        if type(params["limit"]) is not int or not 0 < params["limit"] <= 100:
            raise ValidationError("Invalid context drain limit")
        guard = lambda: self.service._require(host_principal, EVENT_NAME, params, "context_drain")
        guard()
        now = self.service._now()
        with self.service._lock:
            rows = self.service._db.execute("""SELECT r.principal,r.message_id FROM mcp_context_requests r
                JOIN mcp_event_outbox o ON o.event_id=r.event_id AND o.subscription_id=r.destination_id
                JOIN mcp_event_destinations d ON d.id=o.subscription_id AND d.kind='context'
                WHERE o.state IN ('context_queued','context_offering','context_adapter_accepted','context_delivery_unknown',
                    'context_request_queued','context_request_offering','context_request_adapter_accepted','context_request_delivery_unknown')
                  AND (o.next_attempt<=? OR (o.state IN ('context_offering','context_adapter_accepted',
                    'context_request_offering','context_request_adapter_accepted') AND o.lease_until<=?))
                ORDER BY o.next_attempt,o.source_seq,o.subscription_id LIMIT ?""", (now, now, params["limit"])).fetchall()
        deliveries = []
        for row in rows:
            guard()
            scoped = ContextDelivery(self.service, _SubjectHost(self.host, row["principal"]), recovery_guard=guard)
            record = scoped._current_record(row["principal"], row["message_id"])
            if record is None or record["receipt"]["state"] not in LIVE_STATES:
                continue
            receipt = scoped._drive(row["principal"], record["data"]["request"])
            deliveries.append({"message_id": row["message_id"], "event_id": record["event_id"],
                               "state": receipt["state"], "receipt_revision": receipt["receipt_revision"]})
            with self.service._transaction() as db:
                guard()
                db.execute("""UPDATE mcp_event_outbox SET next_attempt=? WHERE event_id=? AND subscription_id=?
                    AND state IN ('context_queued','context_offering','context_adapter_accepted','context_delivery_unknown',
                        'context_request_queued','context_request_offering','context_request_adapter_accepted','context_request_delivery_unknown')""",
                           (self.service._now() + 1, record["event_id"], record["destination_id"]))
        guard()
        return {"deliveries": deliveries, "execution_completed": False}

    def targets(self, principal, params):
        params = _object(params, "context target query")
        _fields(params, {"protocol"}, {"task_ref", "project_ref", "binding_id"})
        if params["protocol"] != PROTOCOL:
            raise ValidationError("Unsupported context protocol")
        for key in set(params) - {"protocol"}:
            _text(params[key], key)
        self._guard(principal, params, "context_targets")
        if self.host is None:
            return {"protocol": PROTOCOL, "targets": [], "coverage": {
                "scope": "registered_qualified_bindings", "complete": False, "reason": "receiver_unbound"}}
        result = self._call("resolve_targets", {"query": params})
        _fields(result, {"targets", "coverage"})
        coverage = _fields(result["coverage"], {"scope", "complete"}, {"reason"})
        if coverage["scope"] != "registered_qualified_bindings" or type(coverage["complete"]) is not bool:
            raise ValidationError("Host discovery coverage is invalid")
        if "reason" in coverage:
            _text(coverage["reason"], "coverage reason")
        if not isinstance(result["targets"], list):
            raise ValidationError("Invalid host targets")
        targets, seen = [], set()
        for raw in result["targets"]:
            binding = _binding(raw)
            if (("task_ref" in params and binding["recipient"]["task_id"] != params["task_ref"])
                    or ("project_ref" in params and binding.get("project_ref") != params["project_ref"])
                    or ("binding_id" in params and binding["target"]["binding_id"] != params["binding_id"])):
                raise ValidationError("Host returned a target outside the query")
            identity = _canonical(binding["target"])
            if identity in seen:
                raise ValidationError("Duplicate host binding")
            seen.add(identity)
            targets.append(binding)
        self._guard(principal, params, "context_targets")
        return {"protocol": PROTOCOL, "targets": targets, "coverage": coverage}

    def _inspect(self, principal, request, phase):
        result = self._call("inspect_binding", {"request": request, "phase": phase})
        if result.get("current") is not True:
            reason = result.get("reason", "unsupported")
            raise _Refusal({"target_ended": "target_ended", "revoked": "revoked",
                            "held": "authority_revoked"}.get(reason, "unsupported_same_turn"))
        _fields(result, {"current", "binding", "sender"})
        binding = _binding(result["binding"])
        if binding["target"] != request["target"]:
            raise _Refusal("stale_binding")
        requested = request["delivery"]["mechanism"]
        if requested != "best_qualified" and requested != binding["mechanism"]:
            raise _Refusal("unsupported_same_turn")
        sender = _fields(result["sender"], {"sender_id", "kind", "identity_evidence_ref", "commission_ref"},
                         {"human_source_evidence_ref"})
        for key in set(sender) - {"kind"}:
            _text(sender[key], key)
        if (sender["sender_id"] != principal or sender["kind"] not in {"agent", "user", "runtime"}
                or sender["commission_ref"] != request["origin"]["commission_ref"]):
            raise _Refusal("unauthorised_sender")
        if request["content"]["kind"] == "relayed_user_instruction" and "human_source_evidence_ref" not in sender:
            raise _Refusal("human_source_unverified")
        return binding, sender

    @staticmethod
    def _deadline(request):
        raw = request["delivery"].get("expires_at")
        return None if raw is None else datetime.fromisoformat(_context_timestamp(raw).replace("Z", "+00:00")).timestamp()

    def _rejected(self, request, code):
        return {"protocol": PROTOCOL, "message_id": request["message_id"], "request_sha256": _hash(request),
                "receipt_revision": 0, "state": "rejected", "admitted": False, "terminal": True,
                "recorded_at": _iso(self.service._now()), "target": request["target"], "transport_receipts": [],
                "reason": {"code": code, "description": "Context notification was not admitted: " + code}}

    def _read(self, db, principal, message_id):
        row = db.execute("""SELECT r.*,e.data_json,o.state AS delivery_state,o.attempts,o.lease_token,
            o.lease_until,o.source_seq FROM mcp_context_requests r
            JOIN mcp_event_source e ON e.event_id=r.event_id
            JOIN mcp_event_outbox o ON o.event_id=r.event_id AND o.subscription_id=r.destination_id
            WHERE r.principal=? AND r.message_id=?""", (principal, message_id)).fetchone()
        if row is None:
            return None
        result = dict(row)
        saved = db.execute("""SELECT evidence_json FROM mcp_event_receipts
            WHERE subscription_id=? AND event_id=? AND principal=? AND receipt_ref LIKE 'ctxrcpt_%'
            ORDER BY rowid DESC LIMIT 1""", (row["destination_id"], row["event_id"], principal)).fetchone()
        if saved is None:
            raise EventError("Context receipt is unavailable; reconcile owner state")
        result["receipt"] = json.loads(saved[0])["receipt"]
        result["data"] = json.loads(row["data_json"])
        if row["delivery_state"] != _outbox_state(result["receipt"]["target"], result["receipt"]["state"]):
            raise EventError("Context state disagrees with its receipt")
        return result

    def _append(self, db, record, receipt, *, now=None, evidence=None):
        now = self.service._now() if now is None else now
        receipt = json.loads(_canonical(receipt))
        receipt["receipt_revision"] = record["receipt"]["receipt_revision"] + 1
        receipt["recorded_at"] = _iso(now)
        receipt["terminal"] = receipt["state"] not in LIVE_STATES
        if receipt["state"] != "delivery_unknown":
            receipt.pop("reconciliation", None)
        if receipt["state"] != "attached":
            receipt.pop("attachment_evidence", None)
        if receipt["state"] != "response_committed":
            receipt.pop("response_evidence", None)
        if receipt["state"] != "superseded":
            receipt.pop("superseded_by_message_id", None)
        db.execute("UPDATE mcp_event_outbox SET state=?,last_error=? WHERE subscription_id=? AND event_id=?",
                   (_outbox_state(receipt["target"], receipt["state"]), receipt.get("reason", {}).get("code"),
                    record["destination_id"], record["event_id"]))
        ref = "ctxrcpt_" + _hash([record["event_id"], receipt["receipt_revision"]])
        retained = {"receipt": receipt}
        if evidence is not None:
            retained["context_evidence"] = evidence
        db.execute("INSERT INTO mcp_event_receipts VALUES (?,?,?,?,?,?,?,?)",
                   (record["destination_id"], record["event_id"], ref, record["principal"],
                    _outbox_state(receipt["target"], receipt["state"]), _canonical(retained).decode(), now, now))
        return receipt

    def notify(self, principal, value):
        request = validate_notify(value)
        self._guard(principal, request, "context_notify")
        digest = _hash(request)
        with self.service._lock:
            previous = self._read(self.service._db, principal, request["message_id"])
        if previous:
            if previous["request_sha256"] != digest:
                raise ConflictError("Context message ID already identifies a different request")
            return self._drive(principal, request) if self.auto_offer else previous["receipt"]
        try:
            binding, sender = self._inspect(principal, request, "admission")
        except _Refusal as refusal:
            return self._rejected(request, refusal.code)
        except ContextHostUnavailable:
            return self._rejected(request, "unsupported_same_turn")
        deadline = self._deadline(request)
        if deadline is not None and deadline <= self.service._now():
            return self._rejected(request, "expired")
        mechanism = binding["mechanism"]
        delivery = {"requirement": "same_active_turn", "requested_mechanism": request["delivery"]["mechanism"],
                    "selected_mechanism": mechanism, "attachment_point": MECHANISMS[mechanism],
                    "on_target_end": "fail", "capability_ref": binding["capability_ref"],
                    "capability_revision": binding["capability_revision"], "qualification_ref": binding["qualification_ref"]}
        if "expires_at" in request["delivery"]:
            delivery["expires_at"] = request["delivery"]["expires_at"]
        payload = {"protocol": PROTOCOL, "message_id": request["message_id"], "target": request["target"],
                   "sender": sender, "recipient": binding["recipient"], "content": request["content"],
                   "origin": request["origin"]}
        event_id = "ctxevt_" + _hash([principal, request["message_id"]])
        event_name = _event_name(request["target"])
        destination = "ctxdst_" + _hash(request["target"])
        data = {**request["target"], "request": request, "sender": sender, "recipient": binding["recipient"],
                "binding": binding, "delivery": delivery, "payload": payload, "payload_sha256": _hash(payload)}
        if (len(_canonical(payload)) > min(MAX_EVENT_BYTES, binding["max_payload_bytes"])
                or len(_canonical({"eventId": event_id, "name": event_name, "timestamp": _iso(self.service._now()),
                                   "data": data, "cursor": "mcp1_" + "x" * 160})) > MAX_EVENT_BYTES):
            return self._rejected(request, "transport_size_exceeded")
        try:
            with self.service._transaction() as db:
                previous = self._read(db, principal, request["message_id"])
                if previous:
                    if previous["request_sha256"] != digest:
                        raise ConflictError("Context message ID already identifies a different request")
                    admitted = previous["receipt"]
                else:
                    # This resolves current runtime authority again after writer
                    # contention. It does not wait for a model context boundary.
                    current_binding, current_sender = self._inspect(principal, request, "admission")
                    if current_binding != binding or current_sender != sender:
                        raise _Refusal("stale_binding")
                    now = self.service._now()
                    if deadline is not None and deadline <= now:
                        raise _Refusal("expired")
                    predecessor = None
                    if "supersedes_message_id" in request:
                        predecessor = self._read(db, principal, request["supersedes_message_id"])
                        if (predecessor is None or predecessor["receipt"]["target"] != request["target"]
                                or predecessor["receipt"]["state"] != "queued" or predecessor["attempts"] != 0):
                            raise _Refusal("supersession_not_safe")
                    old_binding = db.execute("SELECT binding_json FROM mcp_context_bindings WHERE destination_id=?",
                                             (destination,)).fetchone()
                    if old_binding is not None and old_binding[0] != _canonical(binding).decode():
                        raise _Refusal("stale_binding")
                    db.execute("INSERT OR IGNORE INTO mcp_event_destinations VALUES (?,'context',NULL)", (destination,))
                    db.execute("INSERT OR IGNORE INTO mcp_context_bindings VALUES (?,?)",
                               (destination, _canonical(binding).decode()))
                    semantic = {"principal": principal, "name": event_name, "timestamp": _iso(now),
                                "data": data, "task_ref": binding["recipient"]["task_id"]}
                    row = db.execute("""INSERT INTO mcp_event_source
                        (event_id,principal,name,timestamp,data_json,task_ref,digest) VALUES (?,?,?,?,?,?,?)""",
                        (event_id, principal, event_name, _iso(now), _canonical(data).decode(),
                         semantic["task_ref"], _hash(semantic)))
                    db.execute("""INSERT INTO mcp_event_outbox
                        (subscription_id,event_id,source_seq,state,next_attempt,body_bytes)
                        VALUES (?,?,?,?,?,?)""", (destination, event_id, row.lastrowid,
                        _outbox_state(request["target"], "queued"), now, _canonical(payload)))
                    db.execute("INSERT INTO mcp_context_requests VALUES (?,?,?,?,?)",
                               (principal, request["message_id"], event_id, destination, digest))
                    admitted = {"protocol": PROTOCOL, "message_id": request["message_id"], "request_sha256": digest,
                                "receipt_revision": 0, "state": "queued", "admitted": True, "terminal": False,
                                "recorded_at": _iso(now), "target": request["target"], "transport_receipts": [],
                                "sender": sender, "recipient": binding["recipient"], "payload_sha256": data["payload_sha256"],
                                "event": {"event_id": event_id, "type": event_name, "journal_record_ref": "event:" + event_id},
                                "delivery": delivery}
                    record = {"principal": principal, "event_id": event_id, "destination_id": destination,
                              "receipt": {"receipt_revision": -1}}
                    admitted = self._append(db, record, admitted, now=now)
                    if predecessor:
                        receipt = predecessor["receipt"]
                        receipt.update(state="superseded", superseded_by_message_id=request["message_id"],
                                       reason={"code": "superseded", "description": "Replaced before any offer"})
                        self._append(db, predecessor, receipt, now=now)
                    self._guard(principal, request, "context_notify")
        except _Refusal as refusal:
            return self._rejected(request, refusal.code)
        except ContextHostUnavailable:
            return self._rejected(request, "adapter_unavailable")
        except sqlite3.Error as error:
            if getattr(error, "sqlite_errorcode", None) != sqlite3.SQLITE_FULL:
                raise
            # Only admission is inside this catch. A later delivery or receipt
            # write failure cannot be reclassified as non-admission. Confirm
            # the transaction ended and read committed state after rollback;
            # another connection may already have admitted the same identity.
            with self.service._lock:
                if self.service._db.in_transaction:
                    raise
                previous = self._read(self.service._db, principal, request["message_id"])
            if previous is None:
                return self._rejected(request, "capacity_unavailable")
            if previous["request_sha256"] != digest:
                raise ConflictError("Context message ID already identifies a different request")
            admitted = previous["receipt"]
        return self._drive(principal, request) if self.auto_offer else admitted

    @staticmethod
    def _unknown(receipt):
        receipt.update(state="delivery_unknown", reason={"code": "delivery_outcome_unknown",
                       "description": "A context effect may exist; reconcile the original attempt before another offer"},
                       reconciliation={"required": True, "strategy": "runtime_trace_lookup",
                                       "automatic_reoffer_allowed": False})
        return receipt

    def _expire_claim(self, db, record, guard):
        if (record["receipt"]["state"] in {"offering", "adapter_accepted"}
                and record["lease_until"] is not None and record["lease_until"] <= self.service._now()):
            guard()
            receipt = self._unknown(record["receipt"])
            self._append(db, record, receipt)
            db.execute("""UPDATE mcp_event_attempts SET finished_at=?,outcome=?
                WHERE attempt_id=? AND finished_at IS NULL""", (self.service._now(),
                _outbox_state(record["receipt"]["target"], "delivery_unknown"), record["lease_token"]))
            return self._read(db, record["principal"], record["message_id"])
        return record

    def _queued_check(self, record):
        request = record["data"]["request"]
        deadline = self._deadline(request)
        if deadline is not None and deadline <= self.service._now():
            return False, "expired"
        if record["attempts"] >= self.service.max_attempts:
            return False, "runtime_rejected"
        try:
            binding, sender = self._inspect(record["principal"], request, "before_offer")
            if binding != record["data"]["binding"] or sender != record["data"]["sender"]:
                return False, "stale_binding"
        except _Refusal as refusal:
            return False, refusal.code
        except ContextHostUnavailable:
            return False, None
        return True, None

    def _finish_unoffered(self, db, record, code, guard):
        receipt = record["receipt"]
        receipt.update(state=code if code in {"expired", "revoked", "target_ended"} else "rejected",
                       reason={"code": code, "description": "No context offer was issued: " + code})
        guard()
        self._append(db, record, receipt)
        return self._read(db, record["principal"], record["message_id"])

    def status(self, principal, params, *, reconcile=True):
        params = _object(params, "context status")
        _fields(params, {"protocol", "message_id"})
        if params["protocol"] != PROTOCOL:
            raise ValidationError("Unsupported context protocol")
        _identifier(params["message_id"])
        guard = lambda: self._guard(principal, params, "context_status")
        guard()
        with self.service._transaction() as db:
            record = self._read(db, principal, params["message_id"])
            if record is None:
                raise AuthorisationError("Context message is not visible to the authenticated principal")
            record = self._expire_claim(db, record, guard)
            if record["receipt"]["state"] == "queued":
                _, code = self._queued_check(record)
                if code:
                    record = self._finish_unoffered(db, record, code, guard)
            guard()
        if reconcile and record["receipt"]["state"] in {"offering", "adapter_accepted", "delivery_unknown"}:
            return self._reconcile(record, guard)
        return record["receipt"]

    def _offer_record(self, record):
        data, receipt = record["data"], record["receipt"]
        return {"message_id": record["message_id"], "event_id": record["event_id"],
                "attempt_id": receipt["attempt"]["attempt_id"], "sender_id": record["principal"],
                "target": receipt["target"], "recipient": receipt["recipient"], "payload": data["payload"],
                "payload_sha256": receipt["payload_sha256"], "delivery": receipt["delivery"],
                "idempotency_key": record["event_id"]}

    def claim(self, principal, message_id):
        """Private host claim. Persist possible-effect state before host I/O."""
        with self.service._lock:
            record = self._read(self.service._db, principal, _identifier(message_id))
        if record is None:
            raise AuthorisationError("Context message is not visible")
        request = record["data"]["request"]
        guard = lambda: self._guard(principal, request, "context_notify")
        guard()
        with self.service._transaction() as db:
            record = self._read(db, principal, message_id)
            record = self._expire_claim(db, record, guard)
            if record["receipt"]["state"] != "queued":
                return None
            can_offer, code = self._queued_check(record)
            if code:
                self._finish_unoffered(db, record, code, guard)
                return None
            if not can_offer:
                return None
            # A renewed binding has a distinct immutable destination but shares
            # the same recipient stream. It cannot bypass an unresolved offer.
            # Keep existing IDs/snapshots and compare actual identity inside the
            # claim transaction; labels and refreshed evidence refs are not keys.
            stream = _recipient_stream(record["data"]["binding"])
            earlier = db.execute("""SELECT DISTINCT b.binding_json FROM mcp_event_outbox o
                JOIN mcp_context_bindings b ON b.destination_id=o.subscription_id
                WHERE o.source_seq<? AND o.state IN
                ('context_queued','context_offering','context_adapter_accepted','context_delivery_unknown',
                 'context_request_queued','context_request_offering','context_request_adapter_accepted','context_request_delivery_unknown')""",
                (record["source_seq"],))
            for row in earlier:
                if _recipient_stream(json.loads(row["binding_json"])) == stream:
                    return None
            now = self.service._now()
            token = "ctxattempt_" + secrets.token_hex(16)
            receipt = record["receipt"]
            receipt.pop("reason", None)
            receipt["state"] = "offering"
            receipt["attempt"] = {"attempt_id": token, "adapter_id": record["data"]["binding"]["adapter_id"],
                                  "offered_at": _iso(now), "idempotency_key": record["event_id"],
                                  "adapter_evidence_ref": record["data"]["binding"]["qualification_ref"]}
            guard()
            db.execute("""UPDATE mcp_event_outbox SET attempts=attempts+1,lease_token=?,lease_until=?
                WHERE subscription_id=? AND event_id=? AND state=?""",
                       (token, now + self.service.lease_seconds, record["destination_id"], record["event_id"],
                        _outbox_state(receipt["target"], "queued")))
            db.execute("INSERT INTO mcp_event_attempts VALUES (?,?,?,?,NULL,NULL,?)",
                       (token, record["destination_id"], record["event_id"], now,
                        _outbox_state(receipt["target"], "offering")))
            self._append(db, record, receipt, now=now)
            return self._offer_record(self._read(db, principal, message_id))

    def _current_record(self, principal, message_id):
        with self.service._lock:
            return self._read(self.service._db, principal, message_id)

    def _drive(self, principal, request):
        guard = lambda: self._guard(principal, request, "context_notify")
        record = self._current_record(principal, request["message_id"])
        if record["receipt"]["state"] == "queued":
            offer = self.claim(principal, request["message_id"])
            if offer is not None:
                try:
                    result = self._call("offer", {"request": request, "offer": offer})
                    _fields(result, {"outcome", "receipt_ref", "evidence_ref"},
                            {"native_item_id", "transport_receipts"})
                    if result["outcome"] not in {"accepted", "unknown", "no_effect"}:
                        raise ValidationError("Invalid context offer outcome")
                    for key in {"receipt_ref", "evidence_ref"} | ({"native_item_id"} & set(result)):
                        _text(result[key], key)
                except Exception:
                    # Exception, timeout or a malformed result cannot establish
                    # that an issued effect did not happen. Never re-offer here.
                    result = {"outcome": "unknown"}
                with self.service._transaction() as db:
                    current = self._read(db, principal, request["message_id"])
                    if (current["lease_token"] == offer["attempt_id"]
                            and current["receipt"]["state"] in {"offering", "delivery_unknown"}):
                        receipt = current["receipt"]
                        if result["outcome"] == "accepted":
                            receipt["adapter_acceptance"] = {"receipt_id": result["receipt_ref"],
                                "accepted_at": _iso(self.service._now()), "evidence_ref": result["evidence_ref"]}
                            if "native_item_id" in result:
                                receipt["adapter_acceptance"]["native_item_id"] = result["native_item_id"]
                            if receipt["state"] == "offering":
                                receipt["state"] = "adapter_accepted"
                        else:
                            self._unknown(receipt)
                        for transport in result.get("transport_receipts", []):
                            _fields(transport, {"transport", "receipt_id", "outcome", "observed_at", "evidence_ref"})
                            if transport["outcome"] not in {"accepted", "rejected", "unknown"}:
                                raise ValidationError("Invalid transport outcome")
                            for key in {"transport", "receipt_id", "evidence_ref"}:
                                _text(transport[key], key)
                            _context_timestamp(transport["observed_at"])
                            receipt["transport_receipts"].append(transport)
                        guard()
                        self._append(db, current, receipt)
            record = self._current_record(principal, request["message_id"])
        if record["receipt"]["state"] in {"offering", "adapter_accepted", "delivery_unknown"}:
            return self._reconcile(record, guard)
        return record["receipt"]

    def _evidence(self, result, record):
        outcome = result.get("outcome")
        if outcome == "unknown":
            _fields(result, {"outcome"})
            return outcome, None
        request_fence = _request_fence(record["receipt"]["target"])
        success = "response_committed" if request_fence else "attached"
        if outcome not in {success, "no_effect"}:
            raise ValidationError("Invalid context reconciliation")
        _fields(result, {"outcome", "evidence"}, {"still_current"})
        identity_fields = _identity_fields(record["receipt"]["target"])
        required = {"kind", "record_id", "authority_ref", "observed_at", "payload_sha256", "attempt_id", *identity_fields}
        if outcome == "no_effect":
            required |= {"attempt_retired", "retirement_ref"}
        evidence = _fields(result["evidence"], required, {"reason"})
        for key in set(evidence) - {"kind", "observed_at", "reason", "attempt_retired"}:
            _text(evidence[key], key)
        _context_timestamp(evidence["observed_at"])
        expected_kind = ({"runtime_no_effect"} if outcome == "no_effect"
                         else {"runner_response_record"} if request_fence
                         else {"runtime_model_context_event", "model_request_record"})
        if (evidence["kind"] not in expected_kind
                or evidence["attempt_id"] != record["lease_token"]
                or evidence["payload_sha256"] != record["receipt"]["payload_sha256"]
                or any(evidence[key] != record["receipt"]["recipient"][key] for key in identity_fields)):
            raise ValidationError("Receiver evidence does not match the exact context attempt")
        if outcome == success and "reason" in evidence:
            raise ValidationError("Successful context evidence cannot be a refusal")
        if outcome == "no_effect" and evidence["attempt_retired"] is not True:
            raise ValidationError("No-effect evidence requires a retired receiving attempt")
        if "reason" in evidence and evidence["reason"] not in {"target_ended", "expired", "revoked", "runtime_rejected"}:
            raise ValidationError("Invalid no-effect reason")
        if "still_current" in result and type(result["still_current"]) is not bool:
            raise ValidationError("Invalid current-target evidence")
        return outcome, evidence

    def _reconcile(self, record, guard):
        offer = self._offer_record(record)
        query = {"request": record["data"]["request"], "offer": offer}
        if "adapter_acceptance" in record["receipt"]:
            query["receipt_ref"] = record["receipt"]["adapter_acceptance"]["receipt_id"]
        try:
            result = self._call("reconcile", query)
            outcome, evidence = self._evidence(result, record)
        except Exception:
            # An unavailable verifier, foreign receipt or fabricated echo cannot
            # promote state. Retain the unresolved attempt for later readback.
            outcome, evidence = "unknown", None
            result = {"outcome": "unknown"}
        with self.service._transaction() as db:
            current = self._read(db, record["principal"], record["message_id"])
            current = self._expire_claim(db, current, guard)
            if (current["lease_token"] != offer["attempt_id"]
                    or current["receipt"]["state"] not in {"offering", "adapter_accepted", "delivery_unknown"}):
                return current["receipt"]
            receipt = current["receipt"]
            if outcome == "unknown":
                return receipt
            receipt.pop("reason", None)
            if outcome == "attached":
                receipt["state"] = "attached"
                receipt["attachment_evidence"] = {k: v for k, v in evidence.items() if k != "attempt_id"}
            elif outcome == "response_committed":
                receipt["state"] = "response_committed"
                receipt["response_evidence"] = evidence
            else:
                reason = evidence.get("reason")
                deadline = self._deadline(current["data"]["request"])
                if deadline is not None and deadline <= self.service._now():
                    reason = "expired"
                if reason in {"target_ended", "expired", "revoked"}:
                    receipt["state"] = reason
                elif result.get("still_current") is True and current["attempts"] < self.service.max_attempts:
                    receipt["state"] = "queued"
                    receipt.pop("attempt", None)
                    receipt.pop("adapter_acceptance", None)
                else:
                    receipt["state"] = "rejected"
                receipt["reason"] = {"code": reason or "delivery_reconciled_no_effect",
                                     "description": "The receiver independently proved this attempt had no context effect"}
            guard()
            settled = self._append(db, current, receipt, evidence=evidence)
            db.execute("""UPDATE mcp_event_attempts SET finished_at=?,outcome=? WHERE attempt_id=?""",
                       (self.service._now(), _outbox_state(receipt["target"], outcome), offer["attempt_id"]))
            if settled["state"] == "queued":
                db.execute("""UPDATE mcp_event_outbox SET lease_token=NULL,lease_until=NULL
                    WHERE subscription_id=? AND event_id=?""", (current["destination_id"], current["event_id"]))
            return settled
