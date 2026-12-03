"""Outbound federation HTTP, only through Tor. The destination is always built from a validated v3 onion address, so a request can
never be aimed at localhost, a private address, a database port or an ordinary hostname. Redirects are never followed and the
response size is capped. `socks5h` makes the proxy (Tor) resolve the name, so no DNS lookup happens on this machine."""
from __future__ import annotations

import socket
from dataclasses import dataclass
from urllib.parse import urlparse

import httpx

from app.federation.address import AddressError, normalize_onion

MAX_RESPONSE_BYTES = 64 * 1024


class TransportError(Exception):
    """`code` is a fixed string (`unreachable`, `timeout`, `too_large`, `bad_destination`) that is safe to store and show."""

    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


@dataclass(frozen=True)
class Response:
    status: int
    headers: dict[str, str]
    body: bytes


class TorTransport:
    def __init__(self, socks_proxy: str, timeout_seconds: float):
        if not socks_proxy.startswith("socks5h://"):
            raise ValueError("federation_socks_proxy must use socks5h:// so Tor resolves onion names")
        self._client = httpx.Client(proxy=socks_proxy, timeout=timeout_seconds, follow_redirects=False, trust_env=False)

    def post(self, onion: str, path: str, headers: dict[str, str], body: bytes, content_type: str = "application/json") -> Response:
        return self.request("POST", onion, path, headers, body, content_type)

    def get(self, onion: str, path: str, headers: dict[str, str]) -> Response:
        return self.request("GET", onion, path, headers, b"")

    def request(self, method: str, onion: str, path: str, headers: dict[str, str], body: bytes, content_type: str = "application/json") -> Response:
        try:
            host = normalize_onion(onion)
        except AddressError:
            raise TransportError("bad_destination") from None
        if not path.startswith("/federation/v1/") or "?" in path or "#" in path:
            raise TransportError("bad_destination")
        try:
            with self._client.stream(method, f"http://{host}{path}", content=body or None,
                                     headers={**headers, "Content-Type": content_type}) as r:
                data = bytearray()
                for chunk in r.iter_bytes():
                    data += chunk
                    if len(data) > MAX_RESPONSE_BYTES:
                        raise TransportError("too_large")
                return Response(r.status_code, dict(r.headers), bytes(data))
        except TransportError:
            raise
        except httpx.TimeoutException:
            raise TransportError("timeout") from None
        except httpx.HTTPError:
            raise TransportError("unreachable") from None

    def close(self) -> None:
        self._client.close()


def socks_reachable(socks_proxy: str, timeout: float = 1.0) -> bool:
    """Health probe: does Tor's SOCKS port accept a TCP connection? It sends nothing."""
    u = urlparse(socks_proxy)
    try:
        with socket.create_connection((u.hostname, u.port or 9050), timeout=timeout):
            return True
    except (OSError, TypeError):
        return False
