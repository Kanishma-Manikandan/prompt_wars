"""In-memory HTTP request routing for MedChain AI REST API and static UI."""

from __future__ import annotations

import json
import mimetypes
import uuid
from http import HTTPStatus
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

from medchain.api.auth import (
    ALL_ROLES,
    APPROVE_REJECT_ROLES,
    EXECUTE_RESET_ROLES,
    AuthenticationError,
    AuthorizationError,
    OperatorRole,
    authorize_operator,
    issue_session_token,
    verify_same_origin,
)
from medchain.api.security import (
    MAX_REQUEST_BODY_BYTES,
    SECURITY_HEADERS,
    InputValidationError,
    SlidingWindowRateLimiter,
    parse_custom_scenario,
    safe_static_path,
    validate_config_overrides,
    validate_proposal_action,
)
from medchain.api.state_store import (
    InvalidTransitionError,
    NetworkStateStore,
    ProposalNotFoundError,
    compute_scenario_key,
)
from medchain.config import SupplyChainConfig
from medchain.data import get_scenario, list_scenarios
from medchain.domain import ProposalStatus, SupplyScenario
from medchain.engine import analyze_supply_network

WEB_ROOT = Path(__file__).resolve().parent.parent / "web"


def _json_response(
    status: HTTPStatus, payload: dict[str, Any]
) -> tuple[HTTPStatus, dict[str, str], bytes]:
    body = json.dumps(payload).encode("utf-8")
    headers = {
        "Content-Type": "application/json; charset=utf-8",
        "Content-Length": str(len(body)),
        "Cache-Control": "no-store",
        **SECURITY_HEADERS,
    }
    return status, headers, body


def _parse_json_bytes(raw_bytes: bytes) -> Any:
    if not raw_bytes or len(raw_bytes) > MAX_REQUEST_BODY_BYTES:
        raise InputValidationError(
            f"Request body size must be between 1 and {MAX_REQUEST_BODY_BYTES} bytes."
        )
    try:
        return json.loads(raw_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise InputValidationError("Malformed JSON request body.") from exc


def _run_and_register(
    scenario: SupplyScenario,
    config: SupplyChainConfig,
    state_store: NetworkStateStore,
    *,
    include_llm: bool = False,
) -> dict[str, Any]:
    scenario_key = compute_scenario_key(scenario, config)
    known_statuses = state_store.get_statuses_for_scenario(scenario_key)
    report = analyze_supply_network(
        scenario,
        config,
        proposal_statuses=known_statuses,
        include_llm_briefing=include_llm,
    )
    state_store.register_proposals(scenario_key, report.transfer_proposals)
    payload = report.to_dict()
    payload["scenario_key"] = scenario_key
    return payload


def _handle_get(
    raw_path: str,
    headers: dict[str, str],
    state_store: NetworkStateStore,
    web_root: Path,
) -> tuple[HTTPStatus, dict[str, str], bytes]:
    parsed = urlparse(raw_path)
    path = parsed.path

    if path == "/api/health":
        return _json_response(HTTPStatus.OK, {"status": "ok", "service": "medchain-ai"})
    if path == "/api/scenarios":
        return _json_response(HTTPStatus.OK, {"scenarios": list_scenarios()})
    if path == "/api/proposals/audit":
        try:
            authorize_operator(headers, state_store.signing_secret, allowed_roles=ALL_ROLES)
        except AuthenticationError as exc:
            return _json_response(HTTPStatus.UNAUTHORIZED, {"error": str(exc)})
        except AuthorizationError as exc:
            return _json_response(HTTPStatus.FORBIDDEN, {"error": str(exc)})
        return _json_response(HTTPStatus.OK, {"audit_log": state_store.get_audit_log()})

    if path == "/api/analyze":
        params = parse_qs(parsed.query)
        scenario_id = params.get("scenario", ["challenge_baseline"])[0]
        try:
            scenario = get_scenario(scenario_id)
        except KeyError:
            return _json_response(
                HTTPStatus.NOT_FOUND, {"error": f"Unknown scenario '{scenario_id}'."}
            )
        payload = _run_and_register(scenario, SupplyChainConfig(), state_store)
        return _json_response(HTTPStatus.OK, payload)

    static_file = safe_static_path(web_root, path)
    if static_file is None:
        return _json_response(HTTPStatus.NOT_FOUND, {"error": "Resource not found."})

    mime_type, _ = mimetypes.guess_type(str(static_file))
    content_type = mime_type or "application/octet-stream"
    if content_type.startswith("text/") or content_type == "application/javascript":
        content_type = f"{content_type}; charset=utf-8"

    data = static_file.read_bytes()
    resp_headers = {
        "Content-Type": content_type,
        "Content-Length": str(len(data)),
        "Cache-Control": "public, max-age=300",
        **SECURITY_HEADERS,
    }
    return HTTPStatus.OK, resp_headers, data


def _handle_auth_session(
    body: Any, state_store: NetworkStateStore
) -> tuple[HTTPStatus, dict[str, str], bytes]:
    if not isinstance(body, dict):
        raise InputValidationError("Request payload must be a JSON object.")

    # Anonymous requests may only request read-only VIEWER tokens; privileged roles
    # require verified credentials checked against the server-side registry.
    mode = body.get("mode", "")
    if isinstance(mode, str) and mode.strip().lower() == "viewer":
        token = issue_session_token("viewer-guest", OperatorRole.VIEWER, state_store.signing_secret)
        return _json_response(
            HTTPStatus.OK,
            {"token": token, "operator_id": "viewer-guest", "role": OperatorRole.VIEWER.value},
        )

    operator_id = body.get("operator_id")
    credential = body.get("credential")
    if not isinstance(operator_id, str) or not isinstance(credential, str):
        raise AuthenticationError(
            "Valid operator_id and credential are required for authenticated sessions."
        )

    account = state_store.operator_registry.authenticate(operator_id, credential)
    token = issue_session_token(account.operator_id, account.role, state_store.signing_secret)
    return _json_response(
        HTTPStatus.OK,
        {"token": token, "operator_id": account.operator_id, "role": account.role.value},
    )


def _handle_proposal_action(
    body: Any, headers: dict[str, str], state_store: NetworkStateStore
) -> tuple[HTTPStatus, dict[str, str], bytes]:
    scenario_key, proposal_id, new_status = validate_proposal_action(body)
    required_roles = (
        EXECUTE_RESET_ROLES if new_status == ProposalStatus.EXECUTED else APPROVE_REJECT_ROLES
    )
    claims = authorize_operator(headers, state_store.signing_secret, allowed_roles=required_roles)
    req_id = uuid.uuid4().hex[:12]
    updated = state_store.transition_proposal(
        scenario_key,
        proposal_id,
        new_status,
        operator_id=claims.operator_id,
        role=claims.role.value,
        request_id=req_id,
    )
    return _json_response(
        HTTPStatus.OK,
        {
            "request_id": req_id,
            "scenario_key": scenario_key,
            "proposal_id": proposal_id,
            "status": updated.value,
            "operator_id": claims.operator_id,
        },
    )


def _handle_post(
    raw_path: str,
    headers: dict[str, str],
    body_bytes: bytes,
    state_store: NetworkStateStore,
) -> tuple[HTTPStatus, dict[str, str], bytes]:
    path = urlparse(raw_path).path
    try:
        verify_same_origin(headers)
        normalized_headers = {k.lower(): v for k, v in headers.items()}
        content_type = normalized_headers.get("content-type", "")
        if content_type and "application/json" not in content_type.lower():
            return _json_response(
                HTTPStatus.UNSUPPORTED_MEDIA_TYPE,
                {"error": "Content-Type must be application/json."},
            )
        body = _parse_json_bytes(body_bytes)

        if path == "/api/auth/session":
            return _handle_auth_session(body, state_store)

        if path == "/api/analyze":
            if not isinstance(body, dict):
                raise InputValidationError("Request payload must be a JSON object.")
            scenario_id = body.get("scenario_id", "challenge_baseline")
            if not isinstance(scenario_id, str):
                raise InputValidationError("Field 'scenario_id' must be a string.")
            include_llm = body.get("include_llm_briefing", False)
            if not isinstance(include_llm, bool):
                raise InputValidationError("Field 'include_llm_briefing' must be a boolean.")
            try:
                scenario = get_scenario(scenario_id)
            except KeyError as exc:
                raise InputValidationError(f"Unknown scenario_id '{scenario_id}'.") from exc
            config = validate_config_overrides(body.get("config"))
            payload = _run_and_register(scenario, config, state_store, include_llm=include_llm)
            return _json_response(HTTPStatus.OK, payload)

        if path == "/api/analyze-custom":
            if not isinstance(body, dict):
                raise InputValidationError("Request payload must be a JSON object.")
            scenario = parse_custom_scenario(body.get("scenario"))
            config = validate_config_overrides(body.get("config"))
            payload = _run_and_register(scenario, config, state_store)
            return _json_response(HTTPStatus.OK, payload)

        if path == "/api/proposals/action":
            return _handle_proposal_action(body, headers, state_store)

        if path == "/api/proposals/reset":
            claims = authorize_operator(
                headers, state_store.signing_secret, allowed_roles=EXECUTE_RESET_ROLES
            )
            req_id = uuid.uuid4().hex[:12]
            state_store.reset(
                operator_id=claims.operator_id, role=claims.role.value, request_id=req_id
            )
            return _json_response(
                HTTPStatus.OK,
                {"request_id": req_id, "reset": True, "operator_id": claims.operator_id},
            )

        return _json_response(HTTPStatus.NOT_FOUND, {"error": "Endpoint not found."})
    except AuthenticationError as exc:
        return _json_response(HTTPStatus.UNAUTHORIZED, {"error": str(exc)})
    except AuthorizationError as exc:
        return _json_response(HTTPStatus.FORBIDDEN, {"error": str(exc)})
    except ProposalNotFoundError as exc:
        return _json_response(HTTPStatus.NOT_FOUND, {"error": str(exc)})
    except InvalidTransitionError as exc:
        return _json_response(HTTPStatus.CONFLICT, {"error": str(exc)})
    except (InputValidationError, ValueError) as exc:
        return _json_response(HTTPStatus.BAD_REQUEST, {"error": str(exc)})


def dispatch_request(
    method: str,
    raw_path: str,
    body_bytes: bytes,
    state_store: NetworkStateStore,
    *,
    headers: dict[str, str] | None = None,
    web_root: Path = WEB_ROOT,
    rate_limiter: SlidingWindowRateLimiter | None = None,
    client_ip: str = "127.0.0.1",
) -> tuple[HTTPStatus, dict[str, str], bytes]:
    """Route an HTTP request purely in-memory and return (status, headers, body)."""
    if rate_limiter is not None and not rate_limiter.allow(client_ip):
        return _json_response(
            HTTPStatus.TOO_MANY_REQUESTS,
            {"error": "Rate limit exceeded. Please retry shortly."},
        )
    req_headers = headers or {}
    if method == "GET":
        return _handle_get(raw_path, req_headers, state_store, web_root)
    if method == "POST":
        return _handle_post(raw_path, req_headers, body_bytes, state_store)
    return _json_response(HTTPStatus.METHOD_NOT_ALLOWED, {"error": "Method not allowed."})
