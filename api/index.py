"""Vercel Python serverless entrypoint exposing top-level `handler` for MedChain AI."""

from __future__ import annotations

import os
import sys
import tempfile
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlencode, urlparse

_REPO_ROOT = Path(__file__).resolve().parent.parent
_SRC_DIR = _REPO_ROOT / "src"
if str(_SRC_DIR) not in sys.path:
    sys.path.insert(0, str(_SRC_DIR))

from medchain.api.routes import _json_response, dispatch_request  # noqa: E402
from medchain.api.security import (  # noqa: E402
    MAX_REQUEST_BODY_BYTES,
    SlidingWindowRateLimiter,
)
from medchain.api.state_store import NetworkStateStore  # noqa: E402


def _create_vercel_store() -> NetworkStateStore:
    env_state = os.environ.get("MEDCHAIN_STATE_FILE", "").strip()
    state_path = (
        Path(env_state)
        if env_state
        else Path(tempfile.gettempdir()) / "medchain_vercel_state.json"
    )
    return NetworkStateStore(state_file=state_path)


_STORE = _create_vercel_store()
_LIMITER = SlidingWindowRateLimiter()


def _resolve_vercel_path(raw_path: str) -> str:
    """Restore original request path when Vercel rewrites `/(.*)` to `/api/index?__path=/$1`."""
    parsed = urlparse(raw_path)
    params = parse_qs(parsed.query, keep_blank_values=True)
    if "__path" not in params:
        return raw_path
    target_path = params.pop("__path", ["/"])[0] or "/"
    if not target_path.startswith("/"):
        target_path = f"/{target_path}"
    remaining_query = urlencode(params, doseq=True)
    return f"{target_path}?{remaining_query}" if remaining_query else target_path


class handler(BaseHTTPRequestHandler):  # noqa: N801 (Vercel requires exact name `handler`)
    """Vercel serverless BaseHTTPRequestHandler entrypoint."""

    server_version = "MedChainAI/1.0"

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return

    def _write_response(
        self, status: HTTPStatus, headers: dict[str, str], body: bytes
    ) -> None:
        self.send_response(status)
        for key, value in headers.items():
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:  # noqa: N802
        resolved_path = _resolve_vercel_path(self.path)
        client_ip = self.headers.get("x-forwarded-for", "127.0.0.1").split(",")[0].strip()
        status, headers, body = dispatch_request(
            "GET",
            resolved_path,
            b"",
            _STORE,
            headers=dict(self.headers),
            rate_limiter=_LIMITER,
            client_ip=client_ip,
        )
        self._write_response(status, headers, body)

    def do_POST(self) -> None:  # noqa: N802
        raw_len = self.headers.get("Content-Length", "0")
        try:
            content_length = int(raw_len)
        except ValueError:
            content_length = -1

        if content_length <= 0 or content_length > MAX_REQUEST_BODY_BYTES:
            status, headers, body = _json_response(
                HTTPStatus.BAD_REQUEST,
                {
                    "error": (
                        f"Request body size must be between 1 and "
                        f"{MAX_REQUEST_BODY_BYTES} bytes."
                    )
                },
            )
            self._write_response(status, headers, body)
            return

        body_bytes = self.rfile.read(content_length)
        resolved_path = _resolve_vercel_path(self.path)
        client_ip = self.headers.get("x-forwarded-for", "127.0.0.1").split(",")[0].strip()
        status, headers, body = dispatch_request(
            "POST",
            resolved_path,
            body_bytes,
            _STORE,
            headers=dict(self.headers),
            rate_limiter=_LIMITER,
            client_ip=client_ip,
        )
        self._write_response(status, headers, body)
