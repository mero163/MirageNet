"""Shared fixtures: every test gets a fresh, isolated MirageNet application state."""

from __future__ import annotations

from collections.abc import Iterator

import pytest
from fastapi.testclient import TestClient

import backend.app as app_module
from backend.canary import CanaryMonitor
from backend.crypto_evidence import EvidenceVault, RBACManager
from backend.honeypot import HoneypotEnvironment
from backend.state_store import MemoryStore, StateSync

ADMIN = ("soc_admin", "MirageAdmin!2026")
ANALYST = ("analyst_1", "MirageAnalyst!2026")
AUDITOR = ("auditor_1", "MirageAudit!2026")


@pytest.fixture(scope="session")
def _shared_rbac() -> RBACManager:
    # PBKDF2 with 310k iterations is deliberately slow; build the user table once.
    return RBACManager()


@pytest.fixture
def fresh_state(monkeypatch: pytest.MonkeyPatch, _shared_rbac: RBACManager) -> app_module.HoneypotEnvironment:
    canary = CanaryMonitor()
    env = HoneypotEnvironment(canary_monitor=canary)
    _shared_rbac._tokens.clear()
    monkeypatch.setattr(app_module, "canary_monitor", canary)
    monkeypatch.setattr(app_module, "honeypot_env", env)
    monkeypatch.setattr(app_module, "evidence_vault", EvidenceVault())
    monkeypatch.setattr(app_module, "rbac_manager", _shared_rbac)
    monkeypatch.setattr(app_module, "ws_manager", app_module.ConnectionManager())
    monkeypatch.setattr(
        app_module, "state_sync", StateSync(MemoryStore(), app_module._components, seed=app_module._seed_demo_session)
    )
    return env


@pytest.fixture
def client(fresh_state: HoneypotEnvironment) -> Iterator[TestClient]:
    with TestClient(app_module.app) as test_client:
        yield test_client


@pytest.fixture
def session_id(client: TestClient) -> str:
    resp = client.post("/api/sessions", json={"tester_label": "Fixture-Tester", "source_ip": "198.51.100.10"})
    assert resp.status_code == 200
    return resp.json()["session_id"]


def login(client: TestClient, creds: tuple[str, str]) -> str:
    resp = client.post("/api/auth/login", json={"username": creds[0], "password": creds[1]})
    assert resp.status_code == 200, resp.text
    return resp.json()["token"]
