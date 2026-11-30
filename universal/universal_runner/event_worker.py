"""One caller-owned event call over inherited private pipes.

This is an IPC adapter, not an authority or a listener. The native parent owns
the process, deadline, pinned source/runtime, state-directory ACLs and exact
connection grant. Every policy callback asks that same parent for a fresh
decision. A disconnected/invalid reply denies the operation; there is no retry.
"""
from __future__ import annotations

from dataclasses import dataclass, field
import json
from pathlib import Path
import re
from typing import Any, BinaryIO, Callable

from .event_endpoint import EndpointError, EventEndpoint, SubscriptionIntent


SCHEMA = "runner.event-worker/1"
DEFAULT_FRAME_BYTES = 1_048_576


class WorkerProtocolError(Exception):
    def __init__(self):
        super().__init__("Event worker protocol failed")


def _object_pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise WorkerProtocolError()
        result[key] = value
    return result


def _constant(_value):
    raise WorkerProtocolError()


def _text(value, maximum=512):
    return (isinstance(value, str) and 0 < len(value) <= maximum
            and not any(ord(c) < 32 or ord(c) == 127 for c in value))


class FrameChannel:
    """Bounded LF-delimited UTF-8 JSON; duplicate members are invalid."""

    def __init__(self, reader: BinaryIO, writer: BinaryIO, *, max_frame_bytes=DEFAULT_FRAME_BYTES):
        if type(max_frame_bytes) is not int or max_frame_bytes < 256:
            raise ValueError("invalid_host_event_frame_limit")
        self.reader, self.writer, self.maximum = reader, writer, max_frame_bytes

    def read(self) -> dict:
        try:
            raw = self.reader.readline(self.maximum + 1)
            if not raw or len(raw) > self.maximum or not raw.endswith(b"\n"):
                raise WorkerProtocolError()
            value = json.loads(raw.decode("utf-8"), object_pairs_hook=_object_pairs,
                               parse_constant=_constant)
            if type(value) is not dict:
                raise WorkerProtocolError()
            return value
        except (OSError, ValueError, UnicodeError, RecursionError, TypeError):
            raise WorkerProtocolError() from None

    def write(self, value: dict) -> None:
        try:
            raw = json.dumps(value, ensure_ascii=False, allow_nan=False,
                             separators=(",", ":")).encode("utf-8") + b"\n"
            if len(raw) > self.maximum:
                raise WorkerProtocolError()
            written = 0
            while written < len(raw):
                count = self.writer.write(raw[written:])
                if type(count) is not int or count <= 0 or count > len(raw) - written:
                    raise WorkerProtocolError()
                written += count
            self.writer.flush()
        except (OSError, ValueError, UnicodeError, RecursionError, TypeError):
            raise WorkerProtocolError() from None


@dataclass(frozen=True)
class HostCall:
    call_id: str
    principal: str = field(repr=False)
    method: str
    params: Any = field(repr=False)
    runtime: dict = field(repr=False)

    @classmethod
    def parse(cls, value: dict) -> "HostCall":
        if (set(value) != {"schema", "type", "call_id", "principal", "method", "params", "runtime"}
                or value["schema"] != SCHEMA or value["type"] != "call"
                or not isinstance(value["call_id"], str)
                or re.fullmatch(r"[0-9a-f]{32}", value["call_id"]) is None
                or not _text(value["principal"])
                or value["method"] not in EventEndpoint.METHODS
                or value["params"] is not None and type(value["params"]) is not dict
                or type(value["runtime"]) is not dict):
            raise WorkerProtocolError()
        return cls(value["call_id"], value["principal"], value["method"],
                   value["params"], value["runtime"])


class ParentPolicy:
    """No local grant cache. The parent checks its immutable call authority."""

    def __init__(self, channel: FrameChannel, call: HostCall):
        self.channel, self.call, self.sequence, self.failed = channel, call, 0, False

    def _ask(self, kind: str, request: dict) -> bool:
        if self.failed:
            return False
        self.sequence += 1
        try:
            self.channel.write({"schema": SCHEMA, "type": "policy", "call_id": self.call.call_id,
                                "sequence": self.sequence, "kind": kind, "request": request})
            reply = self.channel.read()
            if (set(reply) != {"schema", "type", "call_id", "sequence", "allowed"}
                    or reply["schema"] != SCHEMA or reply["type"] != "policy_result"
                    or reply["call_id"] != self.call.call_id
                    or type(reply["sequence"]) is not int or reply["sequence"] != self.sequence
                    or type(reply["allowed"]) is not bool):
                raise WorkerProtocolError()
            return reply["allowed"]
        except WorkerProtocolError:
            self.failed = True
            return False

    def principal_gate(self, principal: str, method: str) -> bool:
        return (principal == self.call.principal and method == self.call.method
                and self._ask("principal", {"method": method}))

    def authorise(self, principal: str, name: str, arguments: dict, action: str) -> bool:
        return (principal == self.call.principal and action in {"discover", "subscribe", "unsubscribe"}
                and self._ask("event", {"name": name, "arguments": arguments, "action": action}))

    def subscription_gate(self, principal: str, intent: SubscriptionIntent) -> bool:
        return (principal == self.call.principal and intent.method == self.call.method
                and self._ask("subscription", {
                    "method": intent.method, "name": intent.event_name,
                    "arguments": intent.arguments(), "callback_url": intent.callback_url,
                    "effective_ttl_ms": intent.effective_ttl_ms,
                    "ttl_was_supplied": intent.ttl_was_supplied,
                }))


def _runtime_config(value: dict) -> dict:
    required = {"database", "vault_namespace", "definitions", "default_ttl_ms",
                "http_timeout_seconds", "allowed_hosts"}
    if (set(value) != required or not _text(value["database"], 32768)
            or not Path(value["database"]).is_absolute()
            or not _text(value["vault_namespace"], 64)
            or re.fullmatch(r"[A-Za-z0-9_.-]+", value["vault_namespace"]) is None
            or type(value["definitions"]) is not list
            or type(value["default_ttl_ms"]) is not int or value["default_ttl_ms"] <= 0
            or type(value["http_timeout_seconds"]) not in (int, float)
            or not 0 < value["http_timeout_seconds"] <= 300):
        raise WorkerProtocolError()
    hosts = value["allowed_hosts"]
    if hosts is not None and (type(hosts) is not list or not hosts
                             or any(not _text(host, 253) for host in hosts)
                             or len(set(hosts)) != len(hosts)):
        raise WorkerProtocolError()
    names = set()
    for item in value["definitions"]:
        if (type(item) is not dict
                or set(item) != {"name", "description", "input_schema", "payload_schema"}
                or not _text(item["name"], 128) or not _text(item["description"], 4096)
                or type(item["input_schema"]) is not dict or type(item["payload_schema"]) is not dict
                or item["name"] in names):
            raise WorkerProtocolError()
        names.add(item["name"])
    return value


def native_endpoint(call: HostCall, policy: ParentPolicy) -> EventEndpoint:
    """Fixed factory: no module, executable, matcher or callback code from JSON.

    Runtime fields are host-written, separate from MCP params. The native host
    must admit and secure the database directory before launching the child.
    This factory chooses the actual OS vault and verified HTTPS implementation.
    """
    from .transport import SecureHTTPS

    runtime = _runtime_config(call.runtime)
    vault = _LazyNativeVault(runtime["vault_namespace"])
    transport = SecureHTTPS(timeout=runtime["http_timeout_seconds"],
                            allowed_hosts=(set(runtime["allowed_hosts"])
                                           if runtime["allowed_hosts"] is not None else None))

    def register(service):
        for definition in runtime["definitions"]:
            service.register_event(definition["name"], definition["description"],
                                   definition["input_schema"], definition["payload_schema"])

    return EventEndpoint(db_path=runtime["database"], secret_store=vault, transport=transport,
                         register=register, principal_gate=policy.principal_gate,
                         authorise=policy.authorise, subscription_gate=policy.subscription_gate,
                         default_ttl_ms=runtime["default_ttl_ms"])


class _LazyNativeVault:
    """Use the real platform vault only when an operation needs signing keys.

    Context-native destinations have no webhook credential. Deferring opening
    the existing vault avoids requiring a Secret Service session for those
    operations without introducing fake secrets or an alternative key store.
    """
    def __init__(self, namespace):
        self.namespace, self.owner = namespace, None

    def _get_owner(self):
        if self.owner is None:
            from .vaults import native_vault
            self.owner = native_vault(self.namespace)
        return self.owner

    def put(self, value):
        return self._get_owner().put(value)

    def get(self, reference):
        return self._get_owner().get(reference)

    def delete(self, reference):
        return self._get_owner().delete(reference)


_ERROR_MESSAGES = {
    -32601: "Event method not found", -32602: "Invalid event parameters",
    -32003: "Event operation is not authorised", -32015: "Callback endpoint verification failed",
    -32009: "Event state changed; reconcile before retrying", -32000: "Event service is unavailable",
    -32603: "Event service failed",
}


def safe_error(error: BaseException) -> dict:
    code = error.code if isinstance(error, EndpointError) and type(error.code) is int else -32603
    if code not in _ERROR_MESSAGES:
        code = -32603
    result = {"code": code, "message": _ERROR_MESSAGES[code]}
    if code == -32015:
        reason = getattr(error, "reason", None)
        if reason not in {"transport_failed", "http_rejected", "challenge_failed", "verification_failed"}:
            reason = "verification_failed"
        result["data"] = {"reason": reason}
    return result


def serve_once(reader: BinaryIO, writer: BinaryIO, *,
               factory: Callable[[HostCall, ParentPolicy], EventEndpoint] = native_endpoint,
               max_frame_bytes=DEFAULT_FRAME_BYTES) -> int:
    """Handle one call; parent cancellation closes/terminates this owned child."""
    channel = FrameChannel(reader, writer, max_frame_bytes=max_frame_bytes)
    try:
        call = HostCall.parse(channel.read())
    except (WorkerProtocolError, TypeError, ValueError):
        return 2
    policy = ParentPolicy(channel, call)
    response = {"schema": SCHEMA, "type": "result", "call_id": call.call_id}
    try:
        # No vault, database or transport factory is reached before host admission.
        if not policy.principal_gate(call.principal, call.method):
            raise EndpointError(-32003, "Event operation is not authorised")
        endpoint = factory(call, policy)
        result = endpoint.dispatch(call.principal, call.method, call.params)
        if not policy.principal_gate(call.principal, call.method):
            raise EndpointError(-32003, "Event operation is not authorised")
        response["result"] = result
    except Exception as error:
        response["error"] = safe_error(error)
    if policy.failed:
        return 2
    try:
        channel.write(response)
    except WorkerProtocolError:
        return 2
    return 0
