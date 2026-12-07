"""Vercel Python WSGI entrypoint exposing `app` for MedChain AI."""

from __future__ import annotations

import os
import sys
import tempfile
from collections.abc import Callable, Iterable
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


_STORE: NetworkStateStore | None = None
_LIMITER = SlidingWindowRateLimiter()


def _get_store() -> NetworkStateStore:
    global _STORE  # noqa: PLW0603
    if _STORE is None:
        _STORE = _create_vercel_store()
    return _STORE


def _resolve_vercel_path(raw_path: str) -> str:
    """Restore original path when Vercel rewrites `/(.*)` to `/api/index?__path=/$1`."""
    parsed = urlparse(raw_path)
    params = parse_qs(parsed.query, keep_blank_values=True)
    if "__path" not in params:
        return raw_path
    target_path = params.pop("__path", ["/"])[0] or "/"
    if not target_path.startswith("/"):
        target_path = f"/{target_path}"
    remaining_query = urlencode(params, doseq=True)
    return f"{target_path}?{remaining_query}" if remaining_query else target_path


def _extract_headers(environ: dict[str, Any]) -> dict[str, str]:
    headers: dict[str, str] = {}
    for key, value in environ.items():
        if key.startswith("HTTP_") and isinstance(value, str):
            header_name = key[5:].replace("_", "-").lower()
            headers[header_name] = value
    if isinstance(environ.get("CONTENT_TYPE"), str) and environ["CONTENT_TYPE"]:
        headers["content-type"] = environ["CONTENT_TYPE"]
    if isinstance(environ.get("CONTENT_LENGTH"), str) and environ["CONTENT_LENGTH"]:
        headers["content-length"] = environ["CONTENT_LENGTH"]
    return headers


def app(
    environ: dict[str, Any],
    start_response: Callable[[str, list[tuple[str, str]]], Any],
) -> Iterable[bytes]:
    """PEP 3333 WSGI entrypoint compatible with Vercel Python Functions."""
    method = str(environ.get("REQUEST_METHOD", "GET")).upper()
    path_info = str(environ.get("PATH_INFO", "/")) or "/"
    query_string = str(environ.get("QUERY_STRING", ""))
    raw_path = f"{path_info}?{query_string}" if query_string else path_info
    resolved_path = _resolve_vercel_path(raw_path)
    headers = _extract_headers(environ)
    client_ip = headers.get(
        "x-forwarded-for", str(environ.get("REMOTE_ADDR", "127.0.0.1"))
    ).split(",")[0].strip()

    body_bytes = b""
    if method == "POST":
        try:
            content_length = int(environ.get("CONTENT_LENGTH") or "0")
        except ValueError:
            content_length = -1
        if content_length <= 0 or content_length > MAX_REQUEST_BODY_BYTES:
            from http import HTTPStatus

            status, resp_headers, body = _json_response(
                HTTPStatus.BAD_REQUEST,
                {
                    "error": (
                        f"Request body size must be between 1 and "
                        f"{MAX_REQUEST_BODY_BYTES} bytes."
                    )
                },
            )
            start_response(
                f"{status.value} {status.phrase}",
                list(resp_headers.items()),
            )
            return [body]
        wsgi_input = environ.get("wsgi.input")
        body_bytes = wsgi_input.read(content_length) if wsgi_input is not None else b""

    status, resp_headers, body = dispatch_request(
        method,
        resolved_path,
        body_bytes,
        _get_store(),
        headers=headers,
        rate_limiter=_LIMITER,
        client_ip=client_ip,
    )
    start_response(f"{status.value} {status.phrase}", list(resp_headers.items()))
    return [body]


application = app
