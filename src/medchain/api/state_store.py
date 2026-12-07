"""Bounded, file-persistent state store and audit trail for proposal lifecycle."""

from __future__ import annotations

import hashlib
import json
import os
import tempfile
import threading
import uuid
from collections import OrderedDict
from datetime import datetime, timezone
from pathlib import Path

from medchain.api.auth import (
    OperatorRegistry,
    resolve_signing_secret,
)
from medchain.config import SupplyChainConfig
from medchain.domain import ProposalStatus, SupplyScenario, TransferProposal

VALID_STATUS_TRANSITIONS: dict[ProposalStatus, frozenset[ProposalStatus]] = {
    ProposalStatus.PENDING: frozenset({ProposalStatus.APPROVED, ProposalStatus.REJECTED}),
    ProposalStatus.APPROVED: frozenset({ProposalStatus.EXECUTED, ProposalStatus.REJECTED}),
    ProposalStatus.REJECTED: frozenset(),
    ProposalStatus.EXECUTED: frozenset(),
}


class ProposalNotFoundError(LookupError):
    """Raised when attempting to act on an unregistered proposal ID (HTTP 404)."""


class InvalidTransitionError(ValueError):
    """Raised when a proposal transition violates the lifecycle FSM (HTTP 409)."""


def compute_scenario_key(scenario: SupplyScenario, config: SupplyChainConfig) -> str:
    """Compute a deterministic key isolating proposals per scenario and configuration."""
    fingerprint_data = json.dumps(
        {
            "scenario_id": scenario.scenario_id,
            "demand_multiplier": config.demand_multiplier,
            "lead_time_multiplier": config.lead_time_multiplier,
            "max_transfer_distance_km": config.max_transfer_distance_km,
            "safety_stock_days": config.safety_stock_days,
            "batch_count": len(scenario.batches),
        },
        sort_keys=True,
    ).encode("utf-8")
    digest = hashlib.sha256(fingerprint_data).hexdigest()[:12]
    return f"{scenario.scenario_id}:{digest}"


class NetworkStateStore:
    """Thread-safe, bounded, file-persistent store for proposal lifecycle and audit logs."""

    def __init__(
        self,
        state_file: Path | None = None,
        max_proposals: int = 5000,
        max_audit_entries: int = 5000,
        signing_secret: bytes | None = None,
        operator_registry: OperatorRegistry | None = None,
    ) -> None:
        self._lock = threading.Lock()
        self._state_file = state_file
        self._max_proposals = max_proposals
        self._max_audit_entries = max_audit_entries
        self.signing_secret = resolve_signing_secret(explicit_secret=signing_secret)
        if operator_registry is not None:
            self.operator_registry = operator_registry
            self.demo_credentials: dict[str, str] = {}
        else:
            self.operator_registry, self.demo_credentials = OperatorRegistry.from_env()
        self._statuses: OrderedDict[tuple[str, str], ProposalStatus] = OrderedDict()
        self._audit_log: list[dict[str, str]] = []
        if self._state_file is not None and self._state_file.exists():
            self._load_from_disk()

    def _load_from_disk(self) -> None:
        if self._state_file is None:
            return
        try:
            raw = json.loads(self._state_file.read_text(encoding="utf-8"))
            for key_str, status_str in raw.get("statuses", {}).items():
                scenario_key, proposal_id = key_str.split("|", 1)
                self._statuses[(scenario_key, proposal_id)] = ProposalStatus(status_str)
            self._audit_log = list(raw.get("audit_log", []))[-self._max_audit_entries :]
        except (OSError, ValueError, KeyError, json.JSONDecodeError):
            self._statuses.clear()
            self._audit_log.clear()

    def _persist_locked(self) -> None:
        if self._state_file is None:
            return
        self._state_file.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "statuses": {f"{sk}|{pid}": st.value for (sk, pid), st in self._statuses.items()},
            "audit_log": self._audit_log,
        }
        serialized = json.dumps(payload, indent=2)
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=str(self._state_file.parent),
            delete=False,
        ) as tmp:
            tmp.write(serialized)
            tmp_path = Path(tmp.name)
        os.replace(tmp_path, self._state_file)

    def _evict_if_needed_locked(self) -> None:
        while len(self._statuses) > self._max_proposals:
            self._statuses.popitem(last=False)
        if len(self._audit_log) > self._max_audit_entries:
            self._audit_log = self._audit_log[-self._max_audit_entries :]

    def register_proposals(
        self, scenario_key: str, proposals: list[TransferProposal]
    ) -> dict[str, ProposalStatus]:
        """Register generated proposals for `scenario_key` and return known statuses."""
        with self._lock:
            result: dict[str, ProposalStatus] = {}
            for prop in proposals:
                composite = (scenario_key, prop.proposal_id)
                if composite not in self._statuses:
                    self._statuses[composite] = prop.status
                else:
                    self._statuses.move_to_end(composite)
                result[prop.proposal_id] = self._statuses[composite]
            self._evict_if_needed_locked()
            self._persist_locked()
            return result

    def get_statuses_for_scenario(self, scenario_key: str) -> dict[str, ProposalStatus]:
        """Return stored statuses keyed by proposal_id for `scenario_key`."""
        with self._lock:
            return {
                pid: st for (sk, pid), st in self._statuses.items() if sk == scenario_key
            }

    def transition_proposal(
        self,
        scenario_key: str,
        proposal_id: str,
        target_status: ProposalStatus,
        *,
        operator_id: str,
        role: str,
        request_id: str | None = None,
    ) -> ProposalStatus:
        """Validate existence and FSM rules before updating proposal status and audit log."""
        with self._lock:
            composite = (scenario_key, proposal_id)
            if composite not in self._statuses:
                raise ProposalNotFoundError(
                    f"Unknown proposal '{proposal_id}' for scenario '{scenario_key}'."
                )

            current = self._statuses[composite]
            allowed = VALID_STATUS_TRANSITIONS.get(current, frozenset())
            if target_status not in allowed:
                raise InvalidTransitionError(
                    f"Invalid transition from '{current.value}' to '{target_status.value}'."
                )

            self._statuses[composite] = target_status
            self._statuses.move_to_end(composite)
            self._audit_log.append(
                {
                    "request_id": request_id or uuid.uuid4().hex[:12],
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                    "operator_id": operator_id,
                    "role": role,
                    "scenario_key": scenario_key,
                    "proposal_id": proposal_id,
                    "from_status": current.value,
                    "to_status": target_status.value,
                }
            )
            self._evict_if_needed_locked()
            self._persist_locked()
            return target_status

    def reset(
        self, *, operator_id: str, role: str, request_id: str | None = None
    ) -> None:
        """Reset all tracked proposal statuses to pending and record audit event."""
        with self._lock:
            for composite in list(self._statuses.keys()):
                self._statuses[composite] = ProposalStatus.PENDING
            self._audit_log.append(
                {
                    "request_id": request_id or uuid.uuid4().hex[:12],
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                    "operator_id": operator_id,
                    "role": role,
                    "scenario_key": "*",
                    "proposal_id": "*",
                    "from_status": "any",
                    "to_status": ProposalStatus.PENDING.value,
                }
            )
            self._evict_if_needed_locked()
            self._persist_locked()

    def get_audit_log(self) -> list[dict[str, str]]:
        """Return a snapshot copy of the bounded proposal audit trail."""
        with self._lock:
            return list(self._audit_log)
