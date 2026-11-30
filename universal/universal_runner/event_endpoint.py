"""Host-owned MCP method binding for the existing durable EventService.

This module has no listener, worker, CLI, grant store, or task authority. The
native host supplies the authenticated connection principal as a separate
argument and provides live policy callbacks. Request metadata is never identity.
"""
from __future__ import annotations

import json
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from .events import (
    AuthorisationError, CallbackEndpointError, ConflictError, EventError,
    EventService, MAX_EVENT_BYTES, ValidationError,
)


@dataclass(frozen=True)
class SubscriptionIntent:
    """Immutable, secret-free request context for the host's current policy.

    ``effective_ttl_ms`` is the configured default when omitted on the wire;
    explicit null remains None. URL/filter fields are excluded from repr so
    routine exception/log formatting cannot disclose callback query values.
    """

    method: str
    event_name: str
    arguments_json: str = field(repr=False)
    callback_url: str = field(repr=False)
    effective_ttl_ms: int | None
    ttl_was_supplied: bool

    def arguments(self) -> dict[str, Any]:
        return json.loads(self.arguments_json)


class EndpointError(Exception):
    """A stable JSON-RPC error which contains no request or native error text."""

    def __init__(self, code: int, message: str, *, reason: str | None = None):
        self.code = code
        self.message = message
        allowed_reasons = {"transport_failed", "http_rejected", "challenge_failed"}
        self.reason = (reason if isinstance(reason, str) and reason in allowed_reasons
                       else "verification_failed") if reason is not None else None
        super().__init__(message)

    def to_dict(self) -> dict[str, Any]:
        result = {"code": self.code, "message": self.message}
        if self.reason is not None:
            result["data"] = {"reason": self.reason}
        return result


def _json_copy(value: Any) -> Any:
    try:
        raw = json.dumps(value, ensure_ascii=False, allow_nan=False,
                         sort_keys=True, separators=(",", ":")).encode("utf-8")
        if len(raw) > MAX_EVENT_BYTES:
            raise ValueError
        return json.loads(raw)
    except (ValueError, TypeError, UnicodeError, RecursionError):
        raise EndpointError(-32602, "Invalid event parameters") from None


def _text(value: Any) -> bool:
    return (isinstance(value, str) and bool(value)
            and not any(ord(c) < 32 or ord(c) == 127 for c in value))


class EventEndpoint:
    """Bind three MCP methods to durable state using current host policy.

    All constructor arguments are trusted host wiring, never MCP parameters.
    ``principal_gate(principal, method)`` checks the current connection/route
    grant. ``authorise`` has EventService's existing four-argument contract.
    ``subscription_gate(principal, intent)`` additionally checks the callback,
    effective TTL, exact filter and any renewal policy. Only literal True allows
    an operation; exceptions deny it. Revalidation after the callback challenge
    uses the same full intent through a per-call closure, without changing a
    shared service's authoriser.

    ``register`` reopens the same host-owned event definitions. The directory's
    native ACLs, the vault's lifecycle and the host's delivery timer remain the
    embedding host's responsibility. A separate service connection is closed at
    the end of every call; subscription/outbox state remains in the same DB.
    """

    METHODS = frozenset({"events/list", "events/subscribe", "events/unsubscribe"})

    def __init__(self, *, db_path: str | Path, secret_store: Any, transport: Any,
                 register: Callable[[EventService], None],
                 principal_gate: Callable[[str, str], bool],
                 authorise: Callable[[str, str, dict[str, Any], str], bool],
                 subscription_gate: Callable[[str, SubscriptionIntent], bool],
                 default_ttl_ms: int = 3_600_000,
                 clock: Callable[[], float] = time.time):
        if type(default_ttl_ms) is not int or default_ttl_ms <= 0:
            raise ValueError("invalid_default_subscription_ttl")
        if not all(callable(x) for x in
                   (register, principal_gate, authorise, subscription_gate, clock)):
            raise ValueError("host_policy_callbacks_required")
        self.db_path = Path(db_path)
        self.secret_store, self.transport = secret_store, transport
        self.register = register
        self.principal_gate = principal_gate
        self.authorise = authorise
        self.subscription_gate = subscription_gate
        self.default_ttl_ms, self.clock = default_ttl_ms, clock

    def _principal_allowed(self, principal: str, method: str) -> bool:
        try:
            return self.principal_gate(principal, method) is True
        except Exception:
            return False

    def _intent_allowed(self, principal: str, intent: SubscriptionIntent) -> bool:
        try:
            return self.subscription_gate(principal, intent) is True
        except Exception:
            return False

    def _parameters(self, method: str, params: Any) -> tuple[dict, SubscriptionIntent | None]:
        params = _json_copy({} if params is None else params)
        if not isinstance(params, dict) or ("_meta" in params and not isinstance(params["_meta"], dict)):
            raise EndpointError(-32602, "Invalid event parameters")
        allowed = {"cursor", "_meta"} if method == "events/list" else {
            "name", "arguments", "delivery", "_meta"}
        if method == "events/subscribe":
            allowed |= {"cursor", "ttlMs"}
        if set(params) - allowed:
            raise EndpointError(-32602, "Invalid event parameters")
        # Metadata is deliberately discarded, including claimed user/route IDs.
        params.pop("_meta", None)
        if "cursor" in params and params["cursor"] is not None and not _text(params["cursor"]):
            raise EndpointError(-32602, "Invalid event parameters")
        if method == "events/list":
            return params, None
        if (not _text(params.get("name")) or not isinstance(params.get("arguments"), dict)
                or not isinstance(params.get("delivery"), dict)):
            raise EndpointError(-32602, "Invalid event parameters")
        delivery = params["delivery"]
        keys = {"mode", "url", "secret"}
        if (set(delivery) - keys or delivery.get("mode") != "webhook"
                or not _text(delivery.get("url"))
                or method == "events/subscribe" and not _text(delivery.get("secret"))):
            raise EndpointError(-32602, "Invalid event parameters")
        ttl = params.get("ttlMs", self.default_ttl_ms)
        if ttl is not None and (type(ttl) is not int or ttl <= 0):
            raise EndpointError(-32602, "Invalid event parameters")
        intent = SubscriptionIntent(
            method, params["name"],
            json.dumps(params["arguments"], sort_keys=True, ensure_ascii=False,
                       separators=(",", ":"), allow_nan=False),
            delivery["url"], ttl if method == "events/subscribe" else None,
            "ttlMs" in params,
        )
        return params, intent

    def dispatch(self, principal: str, method: str, params: Any = None) -> dict[str, Any]:
        """Return an MCP result or raise EndpointError for the native wrapper.

        The host must get ``principal`` from its verified connection resolver.
        There is intentionally no request-envelope principal field or decoder.
        """
        if not isinstance(method, str) or method not in self.METHODS:
            raise EndpointError(-32601, "Event method not found")
        if (not _text(principal) or len(principal) > 512
                or not self._principal_allowed(principal, method)):
            raise EndpointError(-32003, "Event operation is not authorised")
        parsed, intent = self._parameters(method, params)
        if intent is not None and not self._intent_allowed(principal, intent):
            raise EndpointError(-32003, "Event operation is not authorised")

        def current_policy(subject: str, name: str, arguments: dict, action: str) -> bool:
            # A host callback or future service change cannot switch this call's
            # authenticated identity. Delivery is not exposed by this endpoint.
            if subject != principal or not self._principal_allowed(subject, method):
                return False
            if action in {"subscribe", "unsubscribe"}:
                if intent is None or name != intent.event_name or not self._intent_allowed(subject, intent):
                    return False
            try:
                return self.authorise(subject, name, _json_copy(arguments), action) is True
            except Exception:
                return False

        try:
            with EventService(self.db_path, self.secret_store, current_policy,
                              self.transport, clock=self.clock,
                              default_ttl_ms=self.default_ttl_ms) as service:
                self.register(service)
                if method == "events/list":
                    result = service.list_events(principal, cursor=parsed.get("cursor"))
                    if not self._principal_allowed(principal, method):
                        raise AuthorisationError()
                elif method == "events/subscribe":
                    result = service.subscribe(
                        principal, parsed["name"], parsed["arguments"], parsed["delivery"],
                        cursor=parsed.get("cursor"), ttl_ms=intent.effective_ttl_ms,
                    )
                else:
                    result = service.unsubscribe(
                        principal, parsed["name"], parsed["arguments"], parsed["delivery"])
                return result
        except AuthorisationError:
            raise EndpointError(-32003, "Event operation is not authorised") from None
        except CallbackEndpointError as error:
            raise EndpointError(-32015, "Callback endpoint verification failed",
                                reason=error.reason) from None
        except ValidationError:
            raise EndpointError(-32602, "Invalid event parameters") from None
        except ConflictError:
            raise EndpointError(-32009, "Event state changed; reconcile before retrying") from None
        except EventError:
            raise EndpointError(-32000, "Event service is unavailable") from None
        except Exception:
            raise EndpointError(-32603, "Event service failed") from None
