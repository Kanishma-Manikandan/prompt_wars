"""HMAC-SHA256 bearer authentication, verified credentials, and least-privilege RBAC."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import time
from dataclasses import dataclass
from enum import Enum
from urllib.parse import urlparse


class OperatorRole(str, Enum):
    """Supported authorization roles ordered by privilege level."""

    VIEWER = "viewer"
    PHARMACIST = "pharmacist"
    SUPPLY_DIRECTOR = "supply_director"


APPROVE_REJECT_ROLES = frozenset({OperatorRole.PHARMACIST, OperatorRole.SUPPLY_DIRECTOR})
EXECUTE_RESET_ROLES = frozenset({OperatorRole.SUPPLY_DIRECTOR})
ALL_ROLES = frozenset(
    {OperatorRole.VIEWER, OperatorRole.PHARMACIST, OperatorRole.SUPPLY_DIRECTOR}
)

MIN_PRODUCTION_SECRET_CHARS = 32


class AuthenticationError(PermissionError):
    """Raised when credentials or bearer tokens are missing, invalid, or expired (HTTP 401)."""


class AuthorizationError(PermissionError):
    """Raised when an authenticated operator lacks required role permissions (HTTP 403)."""


@dataclass(frozen=True, slots=True)
class OperatorAccount:
    """Server-side verified operator identity with PBKDF2-HMAC-SHA256 credential hash."""

    operator_id: str
    role: OperatorRole
    salt_hex: str
    credential_hash_hex: str


@dataclass(frozen=True, slots=True)
class OperatorClaims:
    """Verified identity and role extracted from a signed session token."""

    operator_id: str
    role: OperatorRole
    expires_at: int


def generate_signing_secret() -> bytes:
    """Create a cryptographically strong 256-bit HMAC signing key."""
    return secrets.token_bytes(32)


def resolve_signing_secret(*, explicit_secret: bytes | None = None) -> bytes:
    """Load `MEDCHAIN_API_SECRET` or enforce production provisioning rules."""
    if explicit_secret is not None:
        return explicit_secret

    env_mode = os.environ.get("MEDCHAIN_ENV", "development").strip().lower()
    raw_secret = os.environ.get("MEDCHAIN_API_SECRET", "").strip()

    if env_mode == "production":
        if len(raw_secret) < MIN_PRODUCTION_SECRET_CHARS:
            raise ValueError(
                "MEDCHAIN_API_SECRET must be set to at least 32 characters in production."
            )
        return hashlib.sha256(raw_secret.encode("utf-8")).digest()

    if raw_secret:
        return hashlib.sha256(raw_secret.encode("utf-8")).digest()
    return generate_signing_secret()


def hash_credential(credential: str, salt_hex: str) -> str:
    """Derive a PBKDF2-HMAC-SHA256 digest for constant-time credential verification."""
    digest = hashlib.pbkdf2_hmac(
        "sha256",
        credential.encode("utf-8"),
        bytes.fromhex(salt_hex),
        100_000,
    )
    return digest.hex()


def build_operator_account(
    operator_id: str, role: OperatorRole, raw_credential: str
) -> OperatorAccount:
    """Create a salted server-side OperatorAccount record."""
    clean_id = operator_id.strip()
    if not clean_id or len(clean_id) > 64:
        raise ValueError("operator_id must be 1..64 characters.")
    if len(raw_credential) < 8:
        raise ValueError("Operator credential must be at least 8 characters.")
    salt_hex = secrets.token_hex(16)
    return OperatorAccount(
        operator_id=clean_id,
        role=role,
        salt_hex=salt_hex,
        credential_hash_hex=hash_credential(raw_credential, salt_hex),
    )


class OperatorRegistry:
    """Trusted server-side registry mapping verified operator credentials to roles."""

    def __init__(self, accounts: dict[str, OperatorAccount] | None = None) -> None:
        self._accounts: dict[str, OperatorAccount] = dict(accounts or {})

    @classmethod
    def from_env(
        cls, *, allow_ephemeral_demo: bool = True
    ) -> tuple[OperatorRegistry, dict[str, str]]:
        """Load operator accounts from `MEDCHAIN_OPERATOR_KEYS` or create ephemeral demo keys.

        `MEDCHAIN_OPERATOR_KEYS` format: JSON object mapping `operator_id` to
        `{"role": "pharmacist|supply_director|viewer", "credential": "<secret>"}`.
        Returns `(registry, ephemeral_demo_credentials)` where ephemeral credentials are
        populated only in non-production mode when no env keys are configured.
        """
        env_mode = os.environ.get("MEDCHAIN_ENV", "development").strip().lower()
        raw_json = os.environ.get("MEDCHAIN_OPERATOR_KEYS", "").strip()
        if raw_json:
            parsed = json.loads(raw_json)
            if not isinstance(parsed, dict):
                raise ValueError("MEDCHAIN_OPERATOR_KEYS must be a JSON object.")
            accounts: dict[str, OperatorAccount] = {}
            for op_id, spec in parsed.items():
                if not isinstance(spec, dict):
                    raise ValueError("Each operator entry must be an object.")
                role = OperatorRole(str(spec["role"]).strip().lower())
                cred = str(spec["credential"])
                accounts[op_id.strip()] = build_operator_account(op_id, role, cred)
            return cls(accounts), {}

        if env_mode == "production" or not allow_ephemeral_demo:
            if env_mode == "production":
                raise ValueError("MEDCHAIN_OPERATOR_KEYS must be configured in production.")
            return cls({}), {}

        # Non-production local convenience: generate unpredictable per-run credentials.
        pharm_secret = secrets.token_urlsafe(16)
        director_secret = secrets.token_urlsafe(16)
        demo_accounts = {
            "pharm-demo": build_operator_account(
                "pharm-demo", OperatorRole.PHARMACIST, pharm_secret
            ),
            "director-demo": build_operator_account(
                "director-demo", OperatorRole.SUPPLY_DIRECTOR, director_secret
            ),
        }
        return cls(demo_accounts), {
            "pharm-demo": pharm_secret,
            "director-demo": director_secret,
        }

    def authenticate(self, operator_id: str, credential: str) -> OperatorAccount:
        """Verify `operator_id` and `credential` against server-side hashed records."""
        clean_id = operator_id.strip()
        account = self._accounts.get(clean_id)
        if account is None or not credential:
            raise AuthenticationError("Invalid operator credentials.")
        candidate_hex = hash_credential(credential, account.salt_hex)
        if not hmac.compare_digest(candidate_hex, account.credential_hash_hex):
            raise AuthenticationError("Invalid operator credentials.")
        return account


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def _b64url_decode(encoded: str) -> bytes:
    padding = "=" * (-len(encoded) % 4)
    return base64.urlsafe_b64decode(f"{encoded}{padding}".encode("ascii"))


def issue_session_token(
    operator_id: str,
    role: OperatorRole,
    secret: bytes,
    ttl_seconds: int = 3600,
) -> str:
    """Issue a signed, time-bounded HMAC-SHA256 session token."""
    clean_id = operator_id.strip()
    if not clean_id or len(clean_id) > 64:
        raise ValueError("operator_id must be between 1 and 64 characters.")
    if ttl_seconds <= 0:
        raise ValueError("ttl_seconds must be positive.")

    payload = {
        "sub": clean_id,
        "role": role.value,
        "exp": int(time.time()) + ttl_seconds,
    }
    payload_b64 = _b64url_encode(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
    signature = hmac.new(secret, payload_b64.encode("ascii"), hashlib.sha256).digest()
    sig_b64 = _b64url_encode(signature)
    return f"{payload_b64}.{sig_b64}"


def verify_session_token(token: str, secret: bytes) -> OperatorClaims:
    """Verify token signature, expiry, and role claims using constant-time comparison."""
    parts = token.strip().split(".")
    if len(parts) != 2 or not parts[0] or not parts[1]:
        raise AuthenticationError("Malformed authentication token.")

    payload_b64, sig_b64 = parts
    expected_sig = hmac.new(secret, payload_b64.encode("ascii"), hashlib.sha256).digest()
    try:
        actual_sig = _b64url_decode(sig_b64)
    except ValueError as exc:
        raise AuthenticationError("Invalid token encoding.") from exc

    if not hmac.compare_digest(expected_sig, actual_sig):
        raise AuthenticationError("Invalid token signature.")

    try:
        claims = json.loads(_b64url_decode(payload_b64).decode("utf-8"))
        operator_id = str(claims["sub"])
        role = OperatorRole(str(claims["role"]))
        expires_at = int(claims["exp"])
    except (KeyError, TypeError, ValueError, UnicodeDecodeError) as exc:
        raise AuthenticationError("Invalid token claims.") from exc

    if int(time.time()) >= expires_at:
        raise AuthenticationError("Authentication token has expired.")

    return OperatorClaims(operator_id=operator_id, role=role, expires_at=expires_at)


def extract_bearer_token(headers: dict[str, str]) -> str:
    """Extract bearer token from Authorization or X-MedChain-Token header."""
    normalized = {k.lower(): v for k, v in headers.items()}
    auth_header = normalized.get("authorization", "").strip()
    if auth_header.lower().startswith("bearer "):
        token = auth_header[7:].strip()
        if token:
            return token
    alt_token = normalized.get("x-medchain-token", "").strip()
    if alt_token:
        return alt_token
    raise AuthenticationError("Missing bearer authentication token.")


def authorize_operator(
    headers: dict[str, str],
    secret: bytes,
    allowed_roles: frozenset[OperatorRole],
) -> OperatorClaims:
    """Authenticate token and verify operator role is permitted."""
    token = extract_bearer_token(headers)
    claims = verify_session_token(token, secret)
    if claims.role not in allowed_roles:
        raise AuthorizationError(
            f"Role '{claims.role.value}' is not authorized for this operation."
        )
    return claims


def verify_same_origin(headers: dict[str, str]) -> None:
    """Reject cross-origin state-changing requests when an Origin header is supplied."""
    normalized = {k.lower(): v for k, v in headers.items()}
    origin = normalized.get("origin", "").strip()
    if not origin:
        return
    host = normalized.get("host", "").strip()
    parsed = urlparse(origin)
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        raise AuthorizationError("Invalid Origin header.")
    if host and parsed.netloc.lower() != host.lower():
        raise AuthorizationError("Cross-origin state-changing request rejected.")
