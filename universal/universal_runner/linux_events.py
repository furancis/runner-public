"""Linux host pipe binding to the shared durable Events implementation.

The native Runner owns this child, the pipe, the source bytes, and every fresh
policy decision. This module has no listener, scheduler, grant database, or task
authority. Client methods and host-originated methods are separate entry paths.
Only an independently admitted host may originate, deliver, or inspect events.
"""
from __future__ import annotations

from .event_endpoint import EndpointError, EventEndpoint
from .event_worker import (
    DEFAULT_FRAME_BYTES, FrameChannel, HostCall, ParentPolicy, SCHEMA,
    WorkerProtocolError, _text, native_endpoint, safe_error,
)
from .events import AuthorisationError, ConflictError, EventService, ValidationError
from .agent_context import ContextDelivery, ContextHostUnavailable

HOST_METHODS = frozenset({"host/publish", "host/deliver", "host/status", "host/acknowledge", "host/context-drain"})
CONTEXT_METHODS = frozenset({"context/targets", "context/notify", "context/status"})


class LinuxParentPolicy(ParentPolicy):
    """Every host effect asks the existing external authority again.

    During delivery, the subject is read from the durable subscription. It is
    never mistaken for the host call's principal; both are sent separately to
    the native parent's current-grant callback.
    """
    def authorise(self, principal, name, arguments, action):
        if self.call.method in EventEndpoint.METHODS:
            return super().authorise(principal, name, arguments, action)
        permitted = {"host/publish": {"publish"}, "host/deliver": {"deliver"},
                     "host/status": {"inspect"}, "host/acknowledge": {"ack"},
                     "context/targets": {"context_targets"}, "context/notify": {"context_notify"},
                     "context/status": {"context_status"}, "host/context-drain": {"context_drain"}}
        return (action in permitted.get(self.call.method, set())
                and self._ask("event", {"subject": principal, "name": name,
                                         "arguments": arguments, "action": action}))


def _host_call(packet):
    method = packet.get("method")
    if method in EventEndpoint.METHODS:
        return HostCall.parse(packet)
    if method not in HOST_METHODS | CONTEXT_METHODS:
        raise WorkerProtocolError()
    # Reuse the shared strict envelope decoder. Only this native host binding
    # supplies the finite additional method set; client JSON cannot reach it.
    envelope = dict(packet)
    envelope["method"] = "events/list"
    parsed = HostCall.parse(envelope)
    return HostCall(parsed.call_id, parsed.principal, method, parsed.params, parsed.runtime)


class ParentContextHost:
    """Private IPC to the actual host object, sharing the policy sequence.

    No runtime JSON field, MCP metadata or request parameter supplies this port.
    The native parent binds each finite operation to the original call and its
    still-current, non-serialisable connection authority.
    """
    def __init__(self, policy):
        self.policy = policy

    def exchange(self, operation, request):
        if operation not in {"resolve_targets", "inspect_binding", "offer", "reconcile"}:
            raise ContextHostUnavailable("Unsupported context host operation")
        policy = self.policy
        if policy.failed:
            raise ContextHostUnavailable("Context host connection is unavailable")
        policy.sequence += 1
        try:
            policy.channel.write({"schema": SCHEMA, "type": "context", "call_id": policy.call.call_id,
                                  "sequence": policy.sequence, "operation": operation, "request": request})
            reply = policy.channel.read()
            fields = {"schema", "type", "call_id", "sequence"}
            if (set(reply) not in (fields | {"result"}, fields | {"error"})
                    or reply["schema"] != SCHEMA or reply["type"] != "context_result"
                    or reply["call_id"] != policy.call.call_id or type(reply["sequence"]) is not int
                    or reply["sequence"] != policy.sequence):
                raise WorkerProtocolError()
            if "error" in reply:
                if reply["error"] not in {"context_host_unavailable", "context_host_authority_changed"}:
                    raise WorkerProtocolError()
                raise ContextHostUnavailable("Context host authority is unavailable")
            if type(reply["result"]) is not dict:
                raise WorkerProtocolError()
            return reply["result"]
        except WorkerProtocolError:
            policy.failed = True
            raise ContextHostUnavailable("Context host exchange is not current") from None


def dispatch_context(call, endpoint, host):
    with EventService(endpoint.db_path, endpoint.secret_store, endpoint.authorise,
                      endpoint.transport, default_ttl_ms=endpoint.default_ttl_ms,
                      clock=endpoint.clock) as service:
        endpoint.register(service)
        context = ContextDelivery(service, host)
        if call.method == "host/context-drain":
            return context.drain(call.principal, call.params)
        if call.method == "context/targets":
            return context.targets(call.principal, call.params)
        if call.method == "context/notify":
            return context.notify(call.principal, call.params)
        return context.status(call.principal, call.params)


def _parameters(call):
    params = call.params
    expected = {
        "host/publish": {"name", "data", "task_ref", "event_id"},
        "host/deliver": {"limit"},
        "host/status": {"event_id", "subscription_id"},
        "host/acknowledge": {"event_id", "subscription_id", "receipt_ref"},
    }[call.method]
    if type(params) is not dict or set(params) != expected:
        raise EndpointError(-32602, "Invalid event parameters")
    if call.method == "host/deliver":
        if type(params["limit"]) is not int or not 0 < params["limit"] <= 100:
            raise EndpointError(-32602, "Invalid event parameters")
    else:
        for key in expected - {"data"}:
            if not _text(params[key], 2048):
                raise EndpointError(-32602, "Invalid event parameters")
    if call.method == "host/publish" and type(params["data"]) is not dict:
        raise EndpointError(-32602, "Invalid event parameters")
    return params


def dispatch_host(call, endpoint):
    """Reuse the same WAL/outbox, signatures, retries, and receipt semantics."""
    params = _parameters(call)
    with EventService(endpoint.db_path, endpoint.secret_store, endpoint.authorise,
                      endpoint.transport, default_ttl_ms=endpoint.default_ttl_ms,
                      clock=endpoint.clock) as service:
        endpoint.register(service)
        if call.method == "host/publish":
            return service.publish(call.principal, params["name"], params["data"],
                                   params["task_ref"], event_id=params["event_id"])
        if call.method == "host/deliver":
            return {"deliveries": service.deliver_due(limit=params["limit"]),
                    "execution_completed": False}
        if call.method == "host/status":
            return service.delivery_status(call.principal, params["event_id"],
                                           params["subscription_id"])
        return service.acknowledge_execution(call.principal, params["event_id"],
                                             params["subscription_id"], params["receipt_ref"])


def serve_once(reader, writer, *, factory=native_endpoint, max_frame_bytes=DEFAULT_FRAME_BYTES):
    """One native-owned call; no retry and no claim that a consumer executed."""
    channel = FrameChannel(reader, writer, max_frame_bytes=max_frame_bytes)
    try:
        call = _host_call(channel.read())
    except (WorkerProtocolError, TypeError, ValueError):
        return 2
    policy = LinuxParentPolicy(channel, call)
    response = {"schema": SCHEMA, "type": "result", "call_id": call.call_id}
    try:
        if not policy.principal_gate(call.principal, call.method):
            raise EndpointError(-32003, "Event operation is not authorised")
        endpoint = factory(call, policy)
        if call.method in EventEndpoint.METHODS:
            response["result"] = endpoint.dispatch(call.principal, call.method, call.params)
        elif call.method in CONTEXT_METHODS or call.method == "host/context-drain":
            response["result"] = dispatch_context(call, endpoint, ParentContextHost(policy))
        else:
            response["result"] = dispatch_host(call, endpoint)
        if not policy.principal_gate(call.principal, call.method):
            raise EndpointError(-32003, "Event operation is not authorised")
    except Exception as error:
        response.pop("result", None)
        if isinstance(error, AuthorisationError):
            error = EndpointError(-32003, "Event operation is not authorised")
        elif isinstance(error, ConflictError):
            error = EndpointError(-32009, "Event state changed; reconcile before retrying")
        elif isinstance(error, ValidationError):
            error = EndpointError(-32602, "Invalid event parameters")
        response["error"] = safe_error(error)
    if policy.failed:
        return 2
    try:
        channel.write(response)
    except WorkerProtocolError:
        return 2
    return 0


if __name__ == "__main__":
    import sys
    result = serve_once(sys.stdin.buffer, sys.stdout.buffer)
    raise SystemExit(result)
