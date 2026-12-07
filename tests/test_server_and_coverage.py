"""Targeted unit tests for HTTP handler adapter, auth edge cases, state eviction, and CLI."""

from __future__ import annotations

import io
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

from medchain.__main__ import main
from medchain.api.auth import (
    AuthenticationError,
    AuthorizationError,
    OperatorRegistry,
    OperatorRole,
    build_operator_account,
    issue_session_token,
    verify_same_origin,
    verify_session_token,
)
from medchain.api.routes import dispatch_request
from medchain.api.security import (
    MAX_REQUEST_BODY_BYTES,
    InputValidationError,
    parse_custom_scenario,
    validate_config_overrides,
    validate_proposal_action,
)
from medchain.api.server import create_handler_class, create_server
from medchain.api.state_store import NetworkStateStore
from medchain.data import build_challenge_baseline
from medchain.domain import ProposalStatus


class _FakeSocket:
    def __init__(self, raw_request: bytes) -> None:
        self._rfile = io.BytesIO(raw_request)
        self._wfile = io.BytesIO()
        self.timeout: float | None = None

    def settimeout(self, timeout: float) -> None:
        self.timeout = timeout

    def makefile(self, mode: str, *args: object, **kwargs: object) -> io.BytesIO:
        return self._rfile if "r" in mode else self._wfile

    def sendall(self, data: bytes) -> None:
        self._wfile.write(data)


class ServerAndCoverageTests(unittest.TestCase):
    def test_http_handler_adapter_handles_get_post_and_bad_content_length(self) -> None:
        store = NetworkStateStore()
        handler_cls = create_handler_class(store)

        # GET /api/health
        get_sock = _FakeSocket(b"GET /api/health HTTP/1.1\r\nHost: localhost\r\n\r\n")
        fake_server = MagicMock()
        handler_cls(get_sock, ("127.0.0.1", 50000), fake_server)
        get_raw = get_sock._wfile.getvalue().decode("utf-8")
        self.assertIn("200 OK", get_raw)
        self.assertIn('"service": "medchain-ai"', get_raw)

        # POST /api/analyze valid
        body = b'{"scenario_id":"challenge_baseline"}'
        post_req = (
            b"POST /api/analyze HTTP/1.1\r\nHost: localhost\r\n"
            b"Content-Type: application/json\r\n"
            + f"Content-Length: {len(body)}\r\n\r\n".encode("ascii")
            + body
        )
        post_sock = _FakeSocket(post_req)
        handler_cls(post_sock, ("127.0.0.1", 50001), fake_server)
        self.assertIn("200 OK", post_sock._wfile.getvalue().decode("utf-8"))

        # POST with invalid/oversized Content-Length
        bad_len_req = (
            b"POST /api/analyze HTTP/1.1\r\nHost: localhost\r\n"
            b"Content-Length: abc\r\n\r\n"
        )
        bad_sock = _FakeSocket(bad_len_req)
        handler_cls(bad_sock, ("127.0.0.1", 50002), fake_server)
        self.assertIn("400 Bad Request", bad_sock._wfile.getvalue().decode("utf-8"))

        too_big_req = (
            b"POST /api/analyze HTTP/1.1\r\nHost: localhost\r\n"
            + f"Content-Length: {MAX_REQUEST_BODY_BYTES + 5}\r\n\r\n".encode("ascii")
        )
        big_sock = _FakeSocket(too_big_req)
        handler_cls(big_sock, ("127.0.0.1", 50003), fake_server)
        self.assertIn("400 Bad Request", big_sock._wfile.getvalue().decode("utf-8"))

    def test_vercel_entrypoint_serves_dashboard_and_health(self) -> None:
        import importlib.util
        from wsgiref.util import setup_testing_defaults

        entry = Path(__file__).resolve().parent.parent / "api" / "index.py"
        spec = importlib.util.spec_from_file_location("vercel_index", entry)
        assert spec is not None and spec.loader is not None
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)

        def call_wsgi(
            method: str, path_info: str, query: str = "", body: bytes = b""
        ) -> tuple[str, bytes]:
            env: dict[str, object] = {}
            setup_testing_defaults(env)
            env["REQUEST_METHOD"] = method
            env["PATH_INFO"] = path_info
            env["QUERY_STRING"] = query
            env["HTTP_HOST"] = "vercel.app"
            if body:
                env["CONTENT_TYPE"] = "application/json"
                env["CONTENT_LENGTH"] = str(len(body))
                env["wsgi.input"] = io.BytesIO(body)
            captured: list[str] = []

            def start_resp(status: str, headers: list[tuple[str, str]]) -> None:
                captured.append(status)

            chunks = b"".join(module.app(env, start_resp))
            return captured[0], chunks

        st1, b1 = call_wsgi("GET", "/")
        self.assertEqual(st1, "200 OK")
        self.assertIn(b"MedChain AI", b1)

        st2, b2 = call_wsgi(
            "GET", "/api/index", "__path=/api/analyze&scenario=metro_network"
        )
        self.assertEqual(st2, "200 OK")
        self.assertIn(b"metro_network", b2)

        st3, _ = call_wsgi(
            "POST",
            "/api/index",
            "__path=/api/analyze",
            b'{"scenario_id":"challenge_baseline"}',
        )
        self.assertEqual(st3, "200 OK")

        bad_env: dict[str, object] = {}
        setup_testing_defaults(bad_env)
        bad_env["REQUEST_METHOD"] = "POST"
        bad_env["PATH_INFO"] = "/api/analyze"
        bad_env["CONTENT_LENGTH"] = "bad"
        statuses: list[str] = []
        module.app(bad_env, lambda s, h: statuses.append(s))
        self.assertEqual(statuses[0], "400 Bad Request")

    def test_create_server_uses_mocked_http_server_and_prints_demo_creds(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            state_path = Path(tmp) / "s.json"
            with patch("medchain.api.server.ThreadingHTTPServer") as mock_http:
                create_server("127.0.0.1", 8123, state_file=state_path)
                mock_http.assert_called_once()

            fake_srv = MagicMock()
            fake_srv.serve_forever.side_effect = KeyboardInterrupt()
            with patch("medchain.__main__.create_server", return_value=fake_srv):
                self.assertEqual(main(["--port", "8123"]), 0)
                fake_srv.server_close.assert_called_once()

    def test_auth_token_edge_cases_and_origin_validation(self) -> None:
        secret = b"0" * 32
        with self.assertRaises(ValueError):
            build_operator_account("", OperatorRole.VIEWER, "valid-pass-123")
        with self.assertRaises(ValueError):
            build_operator_account("op1", OperatorRole.VIEWER, "short")
        with self.assertRaises(ValueError):
            issue_session_token("", OperatorRole.VIEWER, secret)
        with self.assertRaises(ValueError):
            issue_session_token("op1", OperatorRole.VIEWER, secret, ttl_seconds=0)

        with self.assertRaises(AuthenticationError):
            verify_session_token("not-two-parts", secret)
        with self.assertRaises(AuthenticationError):
            verify_session_token("abc.!!!", secret)

        # Tampered claims payload signed with real secret -> invalid claims
        with self.assertRaises(AuthenticationError):
            verify_session_token(
                issue_session_token("op1", OperatorRole.VIEWER, secret, ttl_seconds=1)[:-1] + "A",
                secret,
            )

        # X-MedChain-Token alternative header works
        tok = issue_session_token("op1", OperatorRole.PHARMACIST, secret, ttl_seconds=60)
        store = NetworkStateStore(signing_secret=secret)
        status, _, _ = dispatch_request(
            "GET",
            "/api/proposals/audit",
            b"",
            store,
            headers={"X-MedChain-Token": tok},
        )
        self.assertEqual(status, 200)

        # Expired token fails verification
        with patch("medchain.api.auth.time.time", return_value=10**12):
            with self.assertRaises(AuthenticationError):
                verify_session_token(tok, secret)

        # Invalid Origin header
        with self.assertRaises(AuthorizationError):
            verify_same_origin({"Origin": "ftp://invalid.local", "Host": "localhost"})

        # Malformed MEDCHAIN_OPERATOR_KEYS
        prev_keys = os.environ.get("MEDCHAIN_OPERATOR_KEYS")
        try:
            os.environ["MEDCHAIN_OPERATOR_KEYS"] = "[]"
            with self.assertRaises(ValueError):
                OperatorRegistry.from_env()
        finally:
            if prev_keys is None:
                os.environ.pop("MEDCHAIN_OPERATOR_KEYS", None)
            else:
                os.environ["MEDCHAIN_OPERATOR_KEYS"] = prev_keys

    def test_state_store_eviction_and_corrupted_file_recovery(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            corrupt = Path(tmp) / "state.json"
            corrupt.write_text("{corrupt json", encoding="utf-8")
            store = NetworkStateStore(
                state_file=corrupt, max_proposals=2, max_audit_entries=2
            )
            self.assertEqual(store.get_audit_log(), [])

            sc = build_challenge_baseline()
            from medchain.engine import analyze_supply_network

            rep = analyze_supply_network(sc)
            store.register_proposals("k1", rep.transfer_proposals)
            # Only 2 proposals kept due to max_proposals=2 eviction
            self.assertEqual(len(store.get_statuses_for_scenario("k1")), 2)

            # Trigger audit log eviction > 2
            for _ in range(3):
                store.reset(operator_id="dir", role="supply_director")
            self.assertEqual(len(store.get_audit_log()), 2)

    def test_security_validator_edge_cases(self) -> None:
        with self.assertRaises(InputValidationError):
            validate_config_overrides("not-a-dict")
        with self.assertRaises(InputValidationError):
            validate_config_overrides({"demand_multiplier": True})
        with self.assertRaises(InputValidationError):
            validate_config_overrides({"min_usable_shelf_life_days": 0})
        with self.assertRaises(InputValidationError):
            validate_proposal_action("not-a-dict")
        with self.assertRaises(InputValidationError):
            validate_proposal_action(
                {"scenario_key": "k", "proposal_id": "p", "status": "bogus"}
            )
        with self.assertRaises(InputValidationError):
            parse_custom_scenario("not-a-dict")

        base = build_challenge_baseline().to_dict()
        empty_fac = json.loads(json.dumps(base))
        empty_fac["facilities"] = []
        with self.assertRaises(InputValidationError):
            parse_custom_scenario(empty_fac)

        dup_med = json.loads(json.dumps(base))
        dup_med["medicines"].append(dup_med["medicines"][0])
        with self.assertRaises(InputValidationError):
            parse_custom_scenario(dup_med)

        long_name = json.loads(json.dumps(base))
        long_name["name"] = "x" * 200
        with self.assertRaises(InputValidationError):
            parse_custom_scenario(long_name)

        bad_type_usage = json.loads(json.dumps(base))
        bad_type_usage["consumption_records"][0]["daily_usage"] = ["bad"]
        with self.assertRaises(InputValidationError):
            parse_custom_scenario(bad_type_usage)

        # Missing scenario_id / bad include_llm_briefing types on /api/analyze
        store = NetworkStateStore()
        st1, _, _ = dispatch_request(
            "POST", "/api/analyze", json.dumps({"scenario_id": 123}).encode(), store
        )
        self.assertEqual(st1, 400)
        payload2 = json.dumps(
            {"scenario_id": "challenge_baseline", "include_llm_briefing": "yes"}
        ).encode()
        st2, _, _ = dispatch_request("POST", "/api/analyze", payload2, store)
        self.assertEqual(st2, 400)


if __name__ == "__main__":
    unittest.main()
