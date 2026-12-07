# Security Policy & Threat Model

## Defenses Implemented

1. **Verified Authentication & Least-Privilege RBAC** (`src/medchain/api/auth.py`)
   - Privileged session tokens require server-verified credentials (`MEDCHAIN_OPERATOR_KEYS` or per-run non-production ephemeral credentials) verified via PBKDF2-HMAC-SHA256 (`100,000` iterations) and constant-time `hmac.compare_digest`.
   - Client-supplied `role` fields are ignored; roles are assigned exclusively from the server-side `OperatorRegistry`. Anonymous `/api/auth/session` calls can only obtain read-only `viewer` tokens (`{"mode": "viewer"}`).
   - Least-privilege RBAC separates permissions:
     - `viewer`: read-only analysis + audit log read (`403` on mutations)
     - `pharmacist`: `approve` / `reject` proposals (`403` on `execute` or `reset`)
     - `supply_director`: `approve` / `reject` / `execute` / `reset`
   - In `MEDCHAIN_ENV=production`, startup fails closed unless `MEDCHAIN_API_SECRET` (>= 32 chars) and `MEDCHAIN_OPERATOR_KEYS` are configured.
2. **Proposal Lifecycle Integrity** (`src/medchain/api/state_store.py`)
   - Proposals are scoped by `scenario_key` (`<scenario_id>:<sha256_prefix>`), validated against registered proposals (`404` on unknown IDs), and constrained by a strict finite-state machine (`pending -> approved|rejected`, `approved -> executed|rejected`, terminal states immutable -> `409 Conflict`, blocking duplicate/replayed execution).
   - All mutations append a `request_id`, UTC timestamp, operator ID, and role to a bounded (`5000`-entry), atomically persisted audit trail (`/api/proposals/audit`).
3. **Input & Content Validation** (`src/medchain/api/security.py`)
   - Hard `1 MiB` payload cap, `Content-Type: application/json` enforcement (`415` on mismatch), finite numeric bounds, ISO-8601 date parsing, and duplicate `facility_id`/`medicine_id`/`batch_id`/consumption-pair rejection.
4. **Transport, CSRF & Browser Hardening** (`src/medchain/api/routes.py`, `src/medchain/api/server.py`)
   - Same-origin `Origin` vs `Host` enforcement on `POST` requests (`403` on cross-origin).
   - Sliding-window per-client rate limiting (`429 Too Many Requests`) and `10.0s` socket timeout.
   - Static asset path confinement via `Path.resolve().is_relative_to(...)`.
   - OWASP headers on all responses: `Content-Security-Policy` (`default-src 'self'`), `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Cross-Origin-Resource-Policy: same-origin`, `Referrer-Policy: no-referrer`.
   - Zero `innerHTML` / `insertAdjacentHTML` / `eval` sinks in modular frontend ES modules.
5. **Secrets & Dependencies**
   - Zero third-party runtime dependencies; optional `GEMINI_API_KEY`, `MEDCHAIN_API_SECRET`, and `MEDCHAIN_OPERATOR_KEYS` are read strictly from environment variables and never logged.
