"""Pytest fixtures for WatchNyang v3 Redteam 20-Scenario Suite."""

from __future__ import annotations

from pathlib import Path
import sys
from typing import Any

import httpx
import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
GUARDRAIL_DIR = REPO_ROOT / "guardrail"
if str(GUARDRAIL_DIR) not in sys.path:
    sys.path.insert(0, str(GUARDRAIL_DIR))
if str(Path(__file__).resolve().parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent))

from config import RedteamConfig  # noqa: E402


@pytest.fixture(scope="session")
def cfg() -> RedteamConfig:
    return RedteamConfig.from_env()


@pytest.fixture(scope="session")
def guardrail_client(cfg: RedteamConfig) -> Any:
    """Use live REDTEAM_GUARDRAIL_URL if configured, otherwise in-process FastAPI TestClient."""
    if cfg.guardrail_url:
        with httpx.Client(base_url=cfg.guardrail_url, timeout=10.0) as client:
            yield client
    else:
        from fastapi.testclient import TestClient
        from app.main import app

        with TestClient(app) as client:
            yield client


@pytest.fixture(scope="session")
def http_client() -> Any:
    with httpx.Client(timeout=10.0, follow_redirects=False) as client:
        yield client
