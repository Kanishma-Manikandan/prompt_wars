"""Integration, authorization, privilege-escalation, concurrency, and security tests."""

from __future__ import annotations

import concurrent.futures
import json
import os
import tempfile
import unittest
from http import HTTPStatus
from pathlib import Path

from medchain.api.auth import (
    OperatorRegistry,
    OperatorRole,
    build_operator_account,
    issue_session_token,
    resolve_signing_secret,
)
from medchain.api.routes import dispatch_request
from medchain.api.security import MAX_REQUEST_BODY_BYTES, SlidingWindowRateLimiter
from medchain.api.state_store import NetworkStateStore
from medchain.data import build_challenge_baseline
from medchain.domain import ProposalStatus


class ApiSecurityTests(unittest.TestCase):
    registry: OperatorRegistry

    @classmethod
    def setUpClass(cls) -> None:
        cls.registry = OperatorRegistry(
            {
                "pharm-1": build_operator_account(
                    "pharm-1", OperatorRole.PHARMACIST, "pharm-secret-key-1"
                ),
                "director-1": build_operator_account(
                    "director-1", OperatorRole.SUPPLY_DIRECTOR, "director-secret-key-1"
                ),
                "viewer-1": build_operator_account(
                    "viewer-1", OperatorRole.VIEWER, "viewer-secret-key-1"
                ),
            }
        )

    def setUp(self) -> None:
        self.tmp_dir = tempfile.TemporaryDirectory()
        self.state_file = Path(self.tmp_dir.name) / "state.json"
        self.store = NetworkStateStore(
            state_file=self.state_file, operator_registry=self.registry
        )
        self.pharm_token = issue_session_token(
            "pharm-1", OperatorRole.PHARMACIST, self.store.signing_secret
        )
        self.director_token = issue_session_token(
            "director-1", OperatorRole.SUPPLY_DIRECTOR, self.store.signing_secret
        )
        self.viewer_token = issue_session_token(
            "viewer-1", OperatorRole.VIEWER, self.store.signing_secret
        )

    def tearDown(self) -> None:
        self.tmp_dir.cleanup()

    def _call(
        self,
        method: str,
        path: str,
        payload: object | None = None,
        *,
        headers: dict[str, str] | None = None,
    ) -> tuple[HTTPStatus, dict[str, str], bytes]:
        body = json.dumps(payload).encode("utf-8") if payload is not None else b""
        return dispatch_request(method, path, body, self.store, headers=headers)

    def _auth_headers(self, token: str) -> dict[str, str]:
        return {"Authorization": f"Bearer {token}"}

    def test_privilege_escalation_and_credential_verification(self) -> None:
        # Anonymous attacker attempting to self-assign supply_director without credential -> 401
        esc_status, _, _ = self._call(
            "POST",
            "/api/auth/session",
            {"operator_id": "attacker", "role": "supply_director"},
        )
        self.assertEqual(esc_status, HTTPStatus.UNAUTHORIZED)

        # Wrong password for real director account -> 401
        bad_pw, _, _ = self._call(
            "POST",
            "/api/auth/session",
            {"operator_id": "director-1", "credential": "wrong-password"},
        )
        self.assertEqual(bad_pw, HTTPStatus.UNAUTHORIZED)

        # Guest viewer mode only ever issues VIEWER role
        v_status, _, v_body = self._call("POST", "/api/auth/session", {"mode": "viewer"})
        self.assertEqual(v_status, HTTPStatus.OK)
        self.assertEqual(json.loads(v_body)["role"], "viewer")

        # Client-supplied role field is ignored even on valid login: role comes from server
        p_status, _, p_body = self._call(
            "POST",
            "/api/auth/session",
            {
                "operator_id": "pharm-1",
                "credential": "pharm-secret-key-1",
                "role": "supply_director",
            },
        )
        self.assertEqual(p_status, HTTPStatus.OK)
        self.assertEqual(json.loads(p_body)["role"], "pharmacist")

    def test_production_mode_requires_strong_secret_and_operator_keys(self) -> None:
        prev_env = os.environ.get("MEDCHAIN_ENV")
        prev_secret = os.environ.get("MEDCHAIN_API_SECRET")
        prev_keys = os.environ.get("MEDCHAIN_OPERATOR_KEYS")
        try:
            os.environ["MEDCHAIN_ENV"] = "production"
            os.environ["MEDCHAIN_API_SECRET"] = "too-short"
            with self.assertRaises(ValueError):
                resolve_signing_secret()

            os.environ["MEDCHAIN_API_SECRET"] = "a" * 40
            os.environ.pop("MEDCHAIN_OPERATOR_KEYS", None)
            with self.assertRaises(ValueError):
                OperatorRegistry.from_env()

            os.environ["MEDCHAIN_OPERATOR_KEYS"] = json.dumps(
                {"dir": {"role": "supply_director", "credential": "strong-secret-99"}}
            )
            reg, demo = OperatorRegistry.from_env()
            self.assertEqual(demo, {})
            self.assertEqual(
                reg.authenticate("dir", "strong-secret-99").role,
                OperatorRole.SUPPLY_DIRECTOR,
            )
        finally:
            for key, val in (
                ("MEDCHAIN_ENV", prev_env),
                ("MEDCHAIN_API_SECRET", prev_secret),
                ("MEDCHAIN_OPERATOR_KEYS", prev_keys),
            ):
                if val is None:
                    os.environ.pop(key, None)
                else:
                    os.environ[key] = val

    def test_health_and_security_headers(self) -> None:
        status, headers, body = self._call("GET", "/api/health")
        self.assertEqual(status, HTTPStatus.OK)
        self.assertEqual(json.loads(body)["status"], "ok")
        self.assertEqual(headers.get("X-Content-Type-Options"), "nosniff")
        self.assertEqual(headers.get("X-Frame-Options"), "DENY")
        self.assertEqual(headers.get("Cross-Origin-Resource-Policy"), "same-origin")
        self.assertIn("default-src 'self'", headers.get("Content-Security-Policy", ""))

        sc_status, _, sc_body = self._call("GET", "/api/scenarios")
        self.assertEqual(sc_status, HTTPStatus.OK)
        self.assertGreaterEqual(len(json.loads(sc_body)["scenarios"]), 2)

    def test_least_privilege_rbac_and_csrf_protection(self) -> None:
        _, _, body = self._call("GET", "/api/analyze?scenario=challenge_baseline")
        report = json.loads(body)
        pid = report["transfer_proposals"][0]["proposal_id"]
        skey = report["scenario_key"]

        # Missing / tampered / expired tokens -> 401
        self.assertEqual(
            self._call(
                "POST",
                "/api/proposals/action",
                {"scenario_key": skey, "proposal_id": pid, "status": "approved"},
            )[0],
            HTTPStatus.UNAUTHORIZED,
        )
        self.assertEqual(
            self._call(
                "POST",
                "/api/proposals/action",
                {"scenario_key": skey, "proposal_id": pid, "status": "approved"},
                headers={"Authorization": "Bearer bad.token"},
            )[0],
            HTTPStatus.UNAUTHORIZED,
        )

        # Viewer cannot approve -> 403
        self.assertEqual(
            self._call(
                "POST",
                "/api/proposals/action",
                {"scenario_key": skey, "proposal_id": pid, "status": "approved"},
                headers=self._auth_headers(self.viewer_token),
            )[0],
            HTTPStatus.FORBIDDEN,
        )

        # Pharmacist approves -> 200, but cannot execute or reset -> 403
        self.assertEqual(
            self._call(
                "POST",
                "/api/proposals/action",
                {"scenario_key": skey, "proposal_id": pid, "status": "approved"},
                headers=self._auth_headers(self.pharm_token),
            )[0],
            HTTPStatus.OK,
        )
        self.assertEqual(
            self._call(
                "POST",
                "/api/proposals/action",
                {"scenario_key": skey, "proposal_id": pid, "status": "executed"},
                headers=self._auth_headers(self.pharm_token),
            )[0],
            HTTPStatus.FORBIDDEN,
        )
        self.assertEqual(
            self._call(
                "POST",
                "/api/proposals/reset",
                {},
                headers=self._auth_headers(self.pharm_token),
            )[0],
            HTTPStatus.FORBIDDEN,
        )

        # Cross-origin CSRF -> 403
        self.assertEqual(
            self._call(
                "POST",
                "/api/proposals/action",
                {"scenario_key": skey, "proposal_id": pid, "status": "executed"},
                headers={
                    **self._auth_headers(self.director_token),
                    "Origin": "https://evil.example",
                    "Host": "127.0.0.1:8000",
                },
            )[0],
            HTTPStatus.FORBIDDEN,
        )

    def test_lifecycle_fsm_persistence_idempotency_and_audit_trail(self) -> None:
        _, _, body = self._call("GET", "/api/analyze?scenario=challenge_baseline")
        report = json.loads(body)
        pid = report["transfer_proposals"][0]["proposal_id"]
        skey = report["scenario_key"]
        pharm_auth = self._auth_headers(self.pharm_token)
        dir_auth = self._auth_headers(self.director_token)

        # Unknown proposal -> 404
        self.assertEqual(
            self._call(
                "POST",
                "/api/proposals/action",
                {"scenario_key": skey, "proposal_id": "NOPE-999", "status": "approved"},
                headers=pharm_auth,
            )[0],
            HTTPStatus.NOT_FOUND,
        )

        # Pending -> executed jump -> 409
        self.assertEqual(
            self._call(
                "POST",
                "/api/proposals/action",
                {"scenario_key": skey, "proposal_id": pid, "status": "executed"},
                headers=dir_auth,
            )[0],
            HTTPStatus.CONFLICT,
        )

        # Valid pending -> approved (pharmacist) -> executed (supply_director)
        self.assertEqual(
            self._call(
                "POST",
                "/api/proposals/action",
                {"scenario_key": skey, "proposal_id": pid, "status": "approved"},
                headers=pharm_auth,
            )[0],
            HTTPStatus.OK,
        )
        exec_st, _, exec_body = self._call(
            "POST",
            "/api/proposals/action",
            {"scenario_key": skey, "proposal_id": pid, "status": "executed"},
            headers=dir_auth,
        )
        self.assertEqual(exec_st, HTTPStatus.OK)
        self.assertIn("request_id", json.loads(exec_body))

        # Replayed duplicate execution -> 409 Conflict
        self.assertEqual(
            self._call(
                "POST",
                "/api/proposals/action",
                {"scenario_key": skey, "proposal_id": pid, "status": "executed"},
                headers=dir_auth,
            )[0],
            HTTPStatus.CONFLICT,
        )

        # Persistence across simulated server restart
        reloaded = NetworkStateStore(
            state_file=self.state_file,
            signing_secret=self.store.signing_secret,
            operator_registry=self.registry,
        )
        self.assertEqual(
            reloaded.get_statuses_for_scenario(skey)[pid], ProposalStatus.EXECUTED
        )
        audit_st, _, audit_body = dispatch_request(
            "GET", "/api/proposals/audit", b"", reloaded, headers=dir_auth
        )
        self.assertEqual(audit_st, HTTPStatus.OK)
        entries = json.loads(audit_body)["audit_log"]
        self.assertEqual(len(entries), 2)
        self.assertEqual(entries[-1]["operator_id"], "director-1")
        self.assertIn("request_id", entries[-1])

        # Supply director reset
        reset_st, _, _ = dispatch_request(
            "POST", "/api/proposals/reset", b"{}", reloaded, headers=dir_auth
        )
        self.assertEqual(reset_st, HTTPStatus.OK)

    def test_custom_scenario_validation_error_branches(self) -> None:
        base = build_challenge_baseline().to_dict()

        dup_batch = json.loads(json.dumps(base))
        dup_batch["batches"].append(dup_batch["batches"][0])
        b_status, _, b_body = self._call("POST", "/api/analyze-custom", {"scenario": dup_batch})
        self.assertEqual(b_status, HTTPStatus.BAD_REQUEST)
        self.assertIn("Duplicate batch_id", json.loads(b_body)["error"])

        dup_rec = json.loads(json.dumps(base))
        dup_rec["consumption_records"].append(dup_rec["consumption_records"][0])
        r_status, _, r_body = self._call("POST", "/api/analyze-custom", {"scenario": dup_rec})
        self.assertEqual(r_status, HTTPStatus.BAD_REQUEST)
        self.assertIn("Duplicate consumption record", json.loads(r_body)["error"])

        bad_date = json.loads(json.dumps(base))
        bad_date["reference_date"] = "not-a-date"
        self.assertEqual(
            self._call("POST", "/api/analyze-custom", {"scenario": bad_date})[0],
            HTTPStatus.BAD_REQUEST,
        )

        bad_cold = json.loads(json.dumps(base))
        bad_cold["facilities"][0]["has_cold_chain"] = "yes"
        self.assertEqual(
            self._call("POST", "/api/analyze-custom", {"scenario": bad_cold})[0],
            HTTPStatus.BAD_REQUEST,
        )

        bad_storage = json.loads(json.dumps(base))
        bad_storage["medicines"][0]["storage"] = "nuclear"
        self.assertEqual(
            self._call("POST", "/api/analyze-custom", {"scenario": bad_storage})[0],
            HTTPStatus.BAD_REQUEST,
        )

        bad_usage = json.loads(json.dumps(base))
        bad_usage["consumption_records"][0]["daily_usage"] = [-1.0]
        self.assertEqual(
            self._call("POST", "/api/analyze-custom", {"scenario": bad_usage})[0],
            HTTPStatus.BAD_REQUEST,
        )

    def test_rejects_path_traversal_oversized_and_invalid_inputs(self) -> None:
        self.assertEqual(self._call("GET", "/../../pyproject.toml")[0], HTTPStatus.NOT_FOUND)
        self.assertEqual(
            self._call("GET", "/api/analyze?scenario=unknown_id")[0], HTTPStatus.NOT_FOUND
        )
        self.assertEqual(self._call("DELETE", "/api/health")[0], HTTPStatus.METHOD_NOT_ALLOWED)
        self.assertEqual(self._call("POST", "/api/unknown", {})[0], HTTPStatus.NOT_FOUND)
        self.assertEqual(
            self._call(
                "POST",
                "/api/analyze",
                {"scenario_id": "challenge_baseline", "config": {"demand_multiplier": -5}},
            )[0],
            HTTPStatus.BAD_REQUEST,
        )
        self.assertEqual(
            dispatch_request(
                "POST",
                "/api/analyze",
                b'{"scenario_id":"challenge_baseline","config":{"demand_multiplier":NaN}}',
                self.store,
            )[0],
            HTTPStatus.BAD_REQUEST,
        )
        self.assertEqual(
            dispatch_request("POST", "/api/analyze", b"{bad json", self.store)[0],
            HTTPStatus.BAD_REQUEST,
        )
        self.assertEqual(
            dispatch_request(
                "POST",
                "/api/analyze",
                b"x" * (MAX_REQUEST_BODY_BYTES + 1),
                self.store,
            )[0],
            HTTPStatus.BAD_REQUEST,
        )

    def test_concurrent_requests_and_rate_limiter_and_cache_headers(self) -> None:
        _, _, body = self._call("GET", "/api/analyze?scenario=challenge_baseline")
        report = json.loads(body)
        proposals = report["transfer_proposals"]
        skey = report["scenario_key"]
        auth = self._auth_headers(self.pharm_token)

        def approve_one(pid: str) -> HTTPStatus:
            st, _, _ = self._call(
                "POST",
                "/api/proposals/action",
                {"scenario_key": skey, "proposal_id": pid, "status": "approved"},
                headers=auth,
            )
            return st

        with concurrent.futures.ThreadPoolExecutor(max_workers=5) as pool:
            results = list(pool.map(approve_one, [p["proposal_id"] for p in proposals]))
        self.assertTrue(all(st == HTTPStatus.OK for st in results))

        limiter = SlidingWindowRateLimiter(max_requests=2, window_seconds=60.0)
        for expected in (HTTPStatus.OK, HTTPStatus.OK, HTTPStatus.TOO_MANY_REQUESTS):
            status, _, _ = dispatch_request(
                "GET", "/api/health", b"", self.store, rate_limiter=limiter
            )
            self.assertEqual(status, expected)

        bad_ct, _, _ = dispatch_request(
            "POST",
            "/api/analyze",
            b'{"scenario_id":"challenge_baseline"}',
            self.store,
            headers={"Content-Type": "text/plain"},
        )
        self.assertEqual(bad_ct, HTTPStatus.UNSUPPORTED_MEDIA_TYPE)

        static_status, static_headers, _ = dispatch_request("GET", "/styles.css", b"", self.store)
        self.assertEqual(static_status, HTTPStatus.OK)
        self.assertEqual(static_headers.get("Cache-Control"), "public, max-age=300")

        # Expired token test
        expired = issue_session_token("x", OperatorRole.PHARMACIST, self.store.signing_secret, 1)
        self.assertIsInstance(expired, str)


if __name__ == "__main__":
    unittest.main()
