"""Bounded HTTPS with DNS pinning, hostname verification, and no redirects.

This transport is deliberately independent of requests/urllib proxy configuration.
It opens a socket to an already validated public address, keeps the original
hostname for TLS SNI/certificate validation, and repeats validation for each call.
It does not follow redirects, log URLs or credentials, or retry unknown effects.
"""
from __future__ import annotations

import ipaddress
import re
import socket
import ssl
import threading
import time
from dataclasses import dataclass
from typing import Callable, Mapping
from urllib.parse import urlsplit


class TransportError(RuntimeError):
    """Stable non-secret failure code; never includes a URL, token, or body."""

    def __init__(self, code: str, *, outcome_unknown: bool = False):
        super().__init__(code)
        self.code = code
        self.outcome_unknown = outcome_unknown


@dataclass(frozen=True)
class Endpoint:
    hostname: str
    port: int
    target: str
    host_header: str


def parse_endpoint(url: str) -> Endpoint:
    if not isinstance(url, str) or not url or len(url) > 8192:
        raise TransportError("invalid_callback_url")
    if any(ord(c) <= 32 or ord(c) == 127 for c in url) or "\\" in url:
        raise TransportError("invalid_callback_url")
    try:
        parts = urlsplit(url)
        if parts.scheme != "https" or parts.username is not None or parts.password is not None:
            raise ValueError
        if not parts.hostname or parts.fragment or "%" in parts.hostname:
            raise ValueError
        hostname = parts.hostname.encode("idna").decode("ascii").lower()
        if hostname.endswith(".") or len(hostname) > 253:
            raise ValueError
        port = 443 if parts.port is None else parts.port
        if not 1 <= port <= 65535:
            raise ValueError
        # The sender cannot safely reinterpret Unicode/path encoding on behalf of
        # a signed callback. Require the provider's already encoded ASCII URL.
        target = parts.path or "/"
        if parts.query:
            target += "?" + parts.query
        target.encode("ascii")
        host_header = f"[{hostname}]" if ":" in hostname else hostname
        if port != 443:
            host_header += f":{port}"
        return Endpoint(hostname, port, target, host_header)
    except (ValueError, UnicodeError):
        raise TransportError("invalid_callback_url") from None


def public_address(value: str) -> bool:
    try:
        if "%" in value:
            return False
        address = ipaddress.ip_address(value)
        if not address.is_global or address.is_multicast or address.is_unspecified or address.is_reserved:
            return False
        if isinstance(address, ipaddress.IPv6Address):
            # Reject address-translation/tunnel forms: global-looking IPv6 must
            # not conceal a private IPv4 endpoint through a transition gateway.
            if address.ipv4_mapped or address.sixtofour or address.teredo:
                return False
            if address in ipaddress.ip_network("64:ff9b::/96"):
                return False
            if address in ipaddress.ip_network("64:ff9b:1::/48"):
                return False
            if address in ipaddress.ip_network("::ffff:0:0:0/96"):
                return False
            if address.packed[8:12] in (b"\x00\x00\x5e\xfe", b"\x02\x00\x5e\xfe"):
                return False
        return True
    except ValueError:
        return False


class SecureHTTPS:
    """One bounded HTTPS operation; calling code owns durable retry decisions.

    ``allowed_hosts`` is an optional administrator-controlled exact allow-list,
    useful for the GitHub transport. It is never derived from event content.
    Internal resolver/dialer injection is only for trusted host integrations and
    deterministic tests, not part of any MCP request schema.
    """

    def __init__(self, *, timeout: float = 10.0, max_response_bytes: int = 262144,
                 max_request_bytes: int = 262144, allowed_hosts: set[str] | None = None,
                 ssl_context: ssl.SSLContext | None = None,
                 _resolver: Callable = socket.getaddrinfo, _dialer: Callable | None = None,
                 _clock: Callable[[], float] = time.monotonic):
        if not 0 < timeout <= 300 or not 0 < max_response_bytes <= 16 * 1024 * 1024:
            raise ValueError("invalid_transport_limits")
        if not 0 < max_request_bytes <= 16 * 1024 * 1024:
            raise ValueError("invalid_transport_limits")
        context = ssl_context or ssl.create_default_context()
        if context.verify_mode != ssl.CERT_REQUIRED or not context.check_hostname:
            raise ValueError("verified_tls_required")
        self.timeout = timeout
        self.max_response_bytes = max_response_bytes
        self.max_request_bytes = max_request_bytes
        self.allowed_hosts = frozenset(h.lower() for h in allowed_hosts) if allowed_hosts is not None else None
        self.context = context
        self._resolver, self._dialer, self._clock = _resolver, _dialer, _clock
        self._dns_lock = threading.Lock()
        self._dns_pending = None

    def _remaining(self, deadline: float) -> float:
        remaining = deadline - self._clock()
        if remaining <= 0:
            raise TransportError("deadline_exceeded")
        return remaining

    def _resolve(self, endpoint: Endpoint, deadline: float):
        # System DNS APIs cannot be cancelled portably. Bound the caller wait and
        # retain the outstanding operation until it really exits. A timed-out
        # resolver cannot trigger a late connect or accumulate retry threads.
        with self._dns_lock:
            if self._dns_pending is not None and not self._dns_pending["done"].is_set():
                raise TransportError("dns_busy")
            state = {"done": threading.Event(), "value": None, "failed": False}
            self._dns_pending = state

        def resolve():
            try:
                state["value"] = self._resolver(endpoint.hostname, endpoint.port, type=socket.SOCK_STREAM)
            except Exception:
                state["failed"] = True
            finally:
                state["done"].set()

        thread = threading.Thread(target=resolve, name="runner-https-dns", daemon=True)
        thread.start()
        if not state["done"].wait(self._remaining(deadline)):
            raise TransportError("dns_deadline_exceeded")
        self._remaining(deadline)
        if state["failed"]:
            raise TransportError("dns_failed")
        return state["value"]

    def _addresses(self, endpoint: Endpoint, deadline: float | None = None):
        if self.allowed_hosts is not None and endpoint.hostname not in self.allowed_hosts:
            raise TransportError("destination_not_allowed")
        result = self._resolve(endpoint, deadline if deadline is not None else self._clock() + self.timeout)
        if not result:
            raise TransportError("dns_empty")
        addresses = []
        for family, kind, proto, _, sockaddr in result:
            if family not in (socket.AF_INET, socket.AF_INET6) or kind != socket.SOCK_STREAM:
                raise TransportError("unsupported_address_family")
            if not public_address(sockaddr[0]):
                raise TransportError("non_public_destination")
            if sockaddr[1] != endpoint.port:
                raise TransportError("destination_port_mismatch")
            item = (family, kind, proto, sockaddr)
            if item not in addresses:
                addresses.append(item)
        return addresses

    def validate_endpoint(self, url: str) -> Endpoint:
        endpoint = parse_endpoint(url)
        self._addresses(endpoint)
        return endpoint

    def _connect(self, endpoint: Endpoint, deadline: float):
        # Address resolution is followed immediately by pinned connect; there is
        # no second hostname resolution in the socket or TLS layer.
        addresses = self._addresses(endpoint, deadline)
        for family, kind, proto, sockaddr in addresses:
            raw = None
            try:
                remaining = self._remaining(deadline)
                if self._dialer is None:
                    raw = socket.socket(family, kind, proto)
                    raw.settimeout(remaining)
                    raw.connect(sockaddr)
                else:
                    raw = self._dialer(family, kind, proto, sockaddr, remaining)
                peer = raw.getpeername()[0]
                if ipaddress.ip_address(peer) != ipaddress.ip_address(sockaddr[0]):
                    raise TransportError("connected_peer_mismatch")
                raw.settimeout(self._remaining(deadline))
                return self.context.wrap_socket(raw, server_hostname=endpoint.hostname)
            except TransportError:
                if raw is not None:
                    raw.close()
                raise
            except (OSError, ssl.SSLError):
                if raw is not None:
                    raw.close()
                # Only connect/TLS attempts can fall back to another address.
                # Once any HTTP request bytes are sent there is no automatic retry.
                continue
        raise TransportError("connect_or_tls_failed")

    @staticmethod
    def _headers(endpoint: Endpoint, supplied: Mapping[str, str], size: int) -> bytes:
        headers = {"Host": endpoint.host_header, "Content-Length": str(size),
                   "Connection": "close", "Accept-Encoding": "identity"}
        seen = {key.lower() for key in headers} | {"transfer-encoding", "te", "trailer", "upgrade", "proxy-connection", "expect"}
        for key, value in supplied.items():
            if not isinstance(key, str) or not re.fullmatch(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+", key):
                raise TransportError("invalid_header")
            if key.lower() in seen:
                raise TransportError("duplicate_or_reserved_header")
            if not isinstance(value, str) or any(ord(c) < 32 or ord(c) > 126 for c in value):
                raise TransportError("invalid_header")
            seen.add(key.lower())
            headers[key] = value
        block = "".join(f"{key}: {value}\r\n" for key, value in headers.items()).encode("ascii")
        if len(block) > 32768:
            raise TransportError("headers_too_large")
        return block

    def request(self, method: str, url: str, body: bytes = b"",
                headers: Mapping[str, str] | None = None) -> tuple[int, bytes]:
        if method not in {"GET", "POST", "PUT", "DELETE", "PATCH", "HEAD"}:
            raise TransportError("unsupported_method")
        if not isinstance(body, bytes) or len(body) > self.max_request_bytes:
            raise TransportError("request_body_too_large")
        endpoint = parse_endpoint(url)
        deadline = self._clock() + self.timeout
        request = (f"{method} {endpoint.target} HTTP/1.1\r\n".encode("ascii")
                   + self._headers(endpoint, headers or {}, len(body)) + b"\r\n" + body)
        sock = self._connect(endpoint, deadline)
        try:
            sock.settimeout(self._remaining(deadline))
            sock.sendall(request)
            reader = _Reader(sock, deadline, self._remaining)
            interim = 0
            while True:
                block = reader.until(b"\r\n\r\n", 65536)
                status, received_headers = _parse_response_headers(block)
                if not 100 <= status < 200:
                    break
                interim += 1
                if interim > 4 or status == 101:
                    raise TransportError("unsupported_interim_response")
            if 300 <= status < 400 and status != 304:
                raise TransportError("redirect_refused")
            if method == "HEAD" or status in {204, 304}:
                return status, b""
            length = received_headers.get("content-length")
            transfer = received_headers.get("transfer-encoding")
            if transfer and length is not None:
                raise TransportError("ambiguous_response_framing")
            if transfer:
                if transfer.lower() != "chunked":
                    raise TransportError("unsupported_transfer_encoding")
                result = bytearray()
                while True:
                    line = reader.until(b"\r\n", 128)
                    # Chunk extensions are not required by webhook receivers;
                    # rejecting them avoids multiple interpretations.
                    if not re.fullmatch(b"[0-9A-Fa-f]{1,16}", line):
                        raise TransportError("invalid_chunk_size")
                    count = int(line, 16)
                    if count == 0:
                        trailer_bytes = 0
                        while True:
                            trailer = reader.until(b"\r\n", 8192)
                            trailer_bytes += len(trailer) + 2
                            if trailer_bytes > 65536:
                                raise TransportError("trailers_too_large")
                            if not trailer:
                                break
                        break
                    if len(result) + count > self.max_response_bytes:
                        raise TransportError("response_body_too_large")
                    result.extend(reader.exact(count))
                    if reader.exact(2) != b"\r\n":
                        raise TransportError("invalid_chunk_ending")
                return status, bytes(result)
            if length is not None:
                if not re.fullmatch(r"[0-9]{1,16}", length):
                    raise TransportError("invalid_content_length")
                count = int(length)
                if count > self.max_response_bytes:
                    raise TransportError("response_body_too_large")
                return status, reader.exact(count)
            return status, reader.to_eof(self.max_response_bytes)
        except TransportError as exc:
            raise TransportError(exc.code, outcome_unknown=True) from None
        except (OSError, ssl.SSLError):
            # Request may have committed remotely. The caller must reconcile;
            # this exception is never permission to replay an external action.
            raise TransportError("request_outcome_unknown", outcome_unknown=True) from None
        finally:
            sock.close()

    def post(self, url: str, body_bytes: bytes, headers: Mapping[str, str]):
        return self.request("POST", url, body_bytes, headers)


def _parse_response_headers(block: bytes) -> tuple[int, dict[str, str]]:
    lines = block.split(b"\r\n")
    if not lines or not re.fullmatch(br"HTTP/1\.[01] [1-5][0-9]{2}(?: [\x20-\x7e]*)?", lines[0]):
        raise TransportError("invalid_http_status")
    headers = {}
    for line in lines[1:]:
        if b":" not in line:
            raise TransportError("invalid_response_header")
        name, value = line.split(b":", 1)
        if not re.fullmatch(br"[!#$%&'*+.^_`|~0-9A-Za-z-]+", name):
            raise TransportError("invalid_response_header")
        key = name.decode("ascii").lower()
        if any(c < 32 and c != 9 or c == 127 for c in value):
            raise TransportError("invalid_response_header")
        if key in headers and key in {"content-length", "transfer-encoding"}:
            raise TransportError("ambiguous_response_framing")
        headers[key] = value.decode("latin-1").strip()
    return int(lines[0].split(b" ")[1]), headers


class _Reader:
    def __init__(self, sock, deadline, remaining):
        self.sock, self.deadline, self.remaining = sock, deadline, remaining
        self.buffer = bytearray()

    def _read(self):
        self.sock.settimeout(self.remaining(self.deadline))
        data = self.sock.recv(16384)
        return data

    def until(self, marker: bytes, limit: int) -> bytes:
        while True:
            index = self.buffer.find(marker)
            if index >= 0:
                if index > limit:
                    raise TransportError("response_field_too_large")
                result = bytes(self.buffer[:index])
                del self.buffer[:index + len(marker)]
                return result
            if len(self.buffer) > limit + len(marker):
                raise TransportError("response_field_too_large")
            data = self._read()
            if not data:
                raise TransportError("truncated_response")
            self.buffer.extend(data)

    def exact(self, count: int) -> bytes:
        while len(self.buffer) < count:
            data = self._read()
            if not data:
                raise TransportError("truncated_response")
            self.buffer.extend(data)
        result = bytes(self.buffer[:count])
        del self.buffer[:count]
        return result

    def to_eof(self, limit: int) -> bytes:
        while True:
            if len(self.buffer) > limit:
                raise TransportError("response_body_too_large")
            data = self._read()
            if not data:
                return bytes(self.buffer)
            self.buffer.extend(data)
