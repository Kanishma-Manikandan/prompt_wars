"""Vercel Python serverless entrypoint exposing `handler` for MedChain AI."""

from __future__ import annotations

import os
import sys
import tempfile
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parent.parent
_SRC_DIR = _REPO_ROOT / "src"
if str(_SRC_DIR) not in sys.path:
    sys.path.insert(0, str(_SRC_DIR))

from medchain.api.server import create_handler_class  # noqa: E402
from medchain.api.state_store import NetworkStateStore  # noqa: E402


def _build_vercel_handler() -> type:
    env_state = os.environ.get("MEDCHAIN_STATE_FILE", "").strip()
    state_path = (
        Path(env_state)
        if env_state
        else Path(tempfile.gettempdir()) / "medchain_vercel_state.json"
    )
    store = NetworkStateStore(state_file=state_path)
    return create_handler_class(store)


handler = _build_vercel_handler()
