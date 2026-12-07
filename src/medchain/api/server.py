"""HTTP server adapter for MedChain AI REST API and static web dashboard."""

from __future__ import annotations

import os
import tempfile
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from medchain.api.routes import _json_response, dispatch_request
from medchain.api.security import MAX_REQUEST_BODY_BYTES, SlidingWindowRateLimiter
from medchain.api.state_store import NetworkStateStore


def create_handler_class(
    state_store: NetworkStateStore,
    rate_limiter: SlidingWindowRateLimiter | None = None,
) -> type[BaseHTTPRequestHandler]:
    """Build a request handler bound to a specific NetworkStateStore instance."""

    limiter = rate_limiter or SlidingWindowRateLimiter()

    class MedChainRequestHandler(BaseHTTPRequestHandler):
        """REST API & static UI adapter delegating to `dispatch_request`."""

        server_version = "MedChainAI/1.0"
        timeout = 10.0

        def setup(self) -> None:
            if hasattr(self.request, "settimeout"):
                self.request.settimeout(self.timeout)
            super().setup()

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
            status, headers, body = dispatch_request(
                "GET",
                self.path,
                b"",
                state_store,
                headers=dict(self.headers),
                rate_limiter=limiter,
                client_ip=self.client_address[0],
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
            status, headers, body = dispatch_request(
                "POST",
                self.path,
                body_bytes,
                state_store,
                headers=dict(self.headers),
                rate_limiter=limiter,
                client_ip=self.client_address[0],
            )
            self._write_response(status, headers, body)

    return MedChainRequestHandler


def create_server(
    host: str = "127.0.0.1",
    port: int = 8000,
    state_file: Path | None = None,
) -> ThreadingHTTPServer:
    """Create a configured ThreadingHTTPServer ready to serve API and dashboard."""
    resolved_state = state_file
    if resolved_state is None:
        env_state = os.environ.get("MEDCHAIN_STATE_FILE", "").strip()
        if env_state:
            resolved_state = Path(env_state)
        else:
            resolved_state = Path(tempfile.gettempdir()) / "medchain_state.json"

    store = NetworkStateStore(state_file=resolved_state)
    if store.demo_credentials:
        print(
            "Local development operator credentials (set MEDCHAIN_OPERATOR_KEYS in production):"
        )
        for op_id, secret in store.demo_credentials.items():
            print(f"  {op_id}: {secret}")

    handler_cls = create_handler_class(store)
    return ThreadingHTTPServer((host, port), handler_cls)
