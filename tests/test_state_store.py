"""Shared state for serverless deployments: several "instances" on one (fake) Upstash Redis."""

from __future__ import annotations

import asyncio
import json
from collections.abc import Iterator

import httpx
import pytest
from fastapi.testclient import TestClient

import backend.app as app_module
from backend.canary import CanaryMonitor
from backend.crypto_evidence import EvidenceVault, RBACManager
from backend.honeypot import HoneypotEnvironment
from backend.state_store import (
    Components,
    Limits,
    MemoryStore,
    StateStoreError,
    StateSync,
    UpstashStore,
    derive_keys,
    prune_components,
    store_from_env,
)
from tests.conftest import ADMIN, login


class FakeUpstash:
    """In-process stand-in for the Upstash REST API (single command, /multi-exec, SET NX PX, EVAL)."""

    def __init__(self) -> None:
        self.data: dict[str, str] = {}
        self.commands: list[list[str]] = []
        self.fail = False

    def _run(self, cmd: list[str]):
        self.commands.append(cmd)
        name = cmd[0].upper()
        if name == "GET":
            return self.data.get(cmd[1])
        if name == "SET":
            key, value, opts = cmd[1], cmd[2], [c.upper() for c in cmd[3:]]
            if "NX" in opts and key in self.data:
                return None
            self.data[key] = value
            return "OK"
        if name == "EVAL":  # only the compare-and-delete lock release script is used
            key, token = cmd[3], cmd[4]
            if self.data.get(key) == token:
                del self.data[key]
                return 1
            return 0
        raise AssertionError(f"unexpected command {cmd}")

    def handler(self, request: httpx.Request) -> httpx.Response:
        assert request.headers["Authorization"] == "Bearer test-token"
        if self.fail:
            return httpx.Response(500, json={"error": "ERR simulated outage"})
        body = json.loads(request.content)
        if request.url.path == "/multi-exec":
            return httpx.Response(200, json=[{"result": self._run(c)} for c in body])
        return httpx.Response(200, json={"result": self._run(body)})

    def store(self, **kwargs) -> UpstashStore:
        return UpstashStore("https://fake.upstash.io", "test-token", transport=httpx.MockTransport(self.handler), **kwargs)


@pytest.fixture(scope="module")
def rbac_template() -> RBACManager:
    return RBACManager()


def make_instance(fake: FakeUpstash, rbac_template: RBACManager, secret: str = "") -> tuple[StateSync, Components]:
    """One simulated serverless instance: its own in-memory objects, sharing the Redis store."""
    canary = CanaryMonitor()
    rbac = RBACManager.__new__(RBACManager)
    rbac._users, rbac._tokens = rbac_template._users, {}
    components = Components(canary, HoneypotEnvironment(canary), EvidenceVault(), rbac)
    sync = StateSync(fake.store(), lambda: components, seed=app_module._seed_demo_session, secret=secret)
    return sync, components


def test_store_selection_from_env() -> None:
    assert isinstance(store_from_env({}), MemoryStore)
    assert isinstance(store_from_env({"UPSTASH_REDIS_REST_URL": "https://x", "UPSTASH_REDIS_REST_TOKEN": "t"}), UpstashStore)
    assert isinstance(store_from_env({"KV_REST_API_URL": "https://x", "KV_REST_API_TOKEN": "t"}), UpstashStore)
    assert isinstance(store_from_env({"KV_REST_API_URL": "https://x"}), MemoryStore)  # token missing


def test_secret_derivation_is_deterministic() -> None:
    assert derive_keys("s3cret") == derive_keys("s3cret")
    assert derive_keys("s3cret") != derive_keys("other")
    aes, seed = derive_keys("s3cret")
    assert len(aes) == 32 and len(seed) == 32


def test_instances_share_sessions_evidence_and_keys(rbac_template: RBACManager) -> None:
    fake = FakeUpstash()
    sync_a, a = make_instance(fake, rbac_template)
    sync_b, b = make_instance(fake, rbac_template)

    async def scenario() -> None:
        async with sync_a.request_scope(mutating=True):
            assert len(a.env.sessions) == 1  # demo session seeded once, in the shared store
            sid = a.env.create_session("Instance-A").session_id
            a.vault.seal_evidence(sid, {"event_type": "terminal_command", "cmd": "whoami"})

        async with sync_b.request_scope(mutating=False):
            assert sid in b.env.sessions and len(b.env.sessions) == 2
            assert b.vault.verify_chain()["integrity_ok"] is True
            assert b.vault.decrypt_evidence("EVD-0001", actor="x")["cmd"] == "whoami"  # same keys on B

        async with sync_b.request_scope(mutating=True):
            b.vault.seal_evidence(sid, {"event_type": "terminal_command", "cmd": "id"})

        sync_a._last_check = 0  # skip the short read cache
        async with sync_a.request_scope(mutating=False):
            report = a.vault.verify_chain()
            assert report["integrity_ok"] is True and report["verified_records"] == 2
            assert sync_a.version == sync_b.version == 2  # seed+write saved together, then B's write

    asyncio.run(scenario())
    assert "miragenet:lock" not in fake.data  # every lock was released


def test_concurrent_writers_do_not_lose_updates(rbac_template: RBACManager) -> None:
    fake = FakeUpstash()
    instances = [make_instance(fake, rbac_template) for _ in range(3)]

    async def writer(sync: StateSync, c: Components, n: int) -> None:
        for i in range(n):
            async with sync.request_scope(mutating=True):
                c.env.create_session(f"writer-{id(c)}-{i}")
                await asyncio.sleep(0.005)  # widen the race window

    async def run() -> None:
        await asyncio.gather(*(writer(sync, c, 4) for sync, c in instances))
        sync, c = instances[0]
        sync._last_check = 0
        async with sync.request_scope(mutating=False):
            assert len(c.env.sessions) == 1 + 3 * 4  # demo + every write

    asyncio.run(run())


def test_reads_are_cached_briefly(rbac_template: RBACManager) -> None:
    fake = FakeUpstash()
    sync, _ = make_instance(fake, rbac_template)

    async def run() -> None:
        async with sync.request_scope(mutating=False):
            pass
        before = len(fake.commands)
        for _ in range(5):
            async with sync.request_scope(mutating=False):
                pass
        assert len(fake.commands) == before  # served from the local copy within READ_CACHE_SECONDS

    asyncio.run(run())


def test_lock_is_released_when_the_handler_fails(rbac_template: RBACManager) -> None:
    fake = FakeUpstash()
    sync, _ = make_instance(fake, rbac_template)

    async def run() -> None:
        with pytest.raises(RuntimeError):
            async with sync.request_scope(mutating=True):
                raise RuntimeError("boom")
        assert "miragenet:lock" not in fake.data

    asyncio.run(run())


def test_lock_timeout_raises(rbac_template: RBACManager) -> None:
    fake = FakeUpstash()
    fake.data["miragenet:lock"] = "held-by-someone-else"
    store = fake.store(lock_timeout=0.2)

    async def run() -> None:
        with pytest.raises(StateStoreError, match="lock"):
            await store.acquire_lock()

    asyncio.run(run())


def test_configured_secret_overrides_stored_keys(rbac_template: RBACManager) -> None:
    fake = FakeUpstash()
    sync, c = make_instance(fake, rbac_template, secret="deployment-secret")

    async def run() -> None:
        async with sync.request_scope(mutating=True):
            c.vault.seal_evidence("S", {"x": 1})

    asyncio.run(run())
    assert "miragenet:keys" not in fake.data
    other = EvidenceVault(*derive_keys("deployment-secret"))
    other.import_state(json.loads(fake.data["miragenet:state"])["state"]["evidence"])
    assert other.verify_chain()["integrity_ok"] is True


def test_pruning_keeps_chain_verifiable_and_ids_unique() -> None:
    canary = CanaryMonitor()
    c = Components(canary, HoneypotEnvironment(canary), EvidenceVault(), RBACManager.__new__(RBACManager))
    c.rbac._tokens = {}
    for i in range(12):
        c.vault.seal_evidence("S", {"i": i})
    sids = [c.env.create_session(f"s{i}").session_id for i in range(6)]
    for sid in sids[:3]:
        c.env.close_session(sid)
    prune_components(c, Limits(max_sessions=4, max_events_per_session=5, max_evidence=5, max_audit=5, max_triggers=5))

    assert len(c.env.sessions) == 4 and sids[0] not in c.env.sessions and sids[5] in c.env.sessions
    report = c.vault.verify_chain()
    assert report["integrity_ok"] is True and report["total_records"] == 5
    assert c.vault.seal_evidence("S", {"i": 99})["evidence_id"] == "EVD-0013"
    assert c.vault.verify_chain()["integrity_ok"] is True


def test_session_roundtrip_keeps_filesystem_changes() -> None:
    canary = CanaryMonitor()
    env = HoneypotEnvironment(canary)
    sid = env.create_session("roundtrip").session_id
    env.execute_terminal_command(sid, "mkdir /tmp/x")
    env.execute_terminal_command(sid, "cd /tmp/x")
    env.execute_terminal_command(sid, "touch loot.txt")

    restored = HoneypotEnvironment(canary)
    restored.import_state(json.loads(json.dumps(env.export_state())))
    session = restored.get_session(sid)
    assert session.cwd == "/tmp/x"
    assert restored.execute_terminal_command(sid, "ls")["output"] == "loot.txt"
    assert session.command_history == ["mkdir /tmp/x", "cd /tmp/x", "touch loot.txt", "ls"]


# ---------------- the real FastAPI app on a shared store ----------------
@pytest.fixture
def redis_app(fresh_state, monkeypatch: pytest.MonkeyPatch) -> Iterator[FakeUpstash]:
    fake = FakeUpstash()
    monkeypatch.setattr(
        app_module, "state_sync", StateSync(fake.store(), app_module._components, seed=app_module._seed_demo_session, secret="")
    )
    yield fake


def _cold_start(fake: FakeUpstash, monkeypatch: pytest.MonkeyPatch) -> None:
    """Throw away every in-process object, like a brand-new serverless instance."""
    canary = CanaryMonitor()
    monkeypatch.setattr(app_module, "canary_monitor", canary)
    monkeypatch.setattr(app_module, "honeypot_env", HoneypotEnvironment(canary))
    monkeypatch.setattr(app_module, "evidence_vault", EvidenceVault())
    app_module.rbac_manager._tokens = {}
    monkeypatch.setattr(
        app_module, "state_sync", StateSync(fake.store(), app_module._components, seed=app_module._seed_demo_session, secret="")
    )


def test_api_state_survives_a_cold_start(redis_app: FakeUpstash, monkeypatch: pytest.MonkeyPatch) -> None:
    with TestClient(app_module.app) as client:
        snap = client.get("/api/dashboard/state").json()
        assert snap["storage"] == {"kind": "redis", "shared": True}
        assert [s["tester_label"] for s in snap["sessions"]] == ["Demo-Security-Tester"]

        sid = client.post("/api/sessions", json={"tester_label": "Vercel"}).json()["session_id"]
        client.post(f"/api/sessions/{sid}/scenario", json={"scenario_id": "canary_exfil"})
        token = login(client, ADMIN)

    _cold_start(redis_app, monkeypatch)

    with TestClient(app_module.app) as client:
        snap = client.get("/api/dashboard/state").json()
        assert len(snap["sessions"]) == 2  # not re-seeded, nothing lost
        assert snap["integrity"]["integrity_ok"] is True and snap["integrity"]["total_records"] == 3
        assert len(snap["canary_triggers"]) == 1
        # the login token and the evidence keys both survived the restart
        decrypted = client.get("/api/evidence/EVD-0002/decrypt", headers={"X-Auth-Token": token})
        assert decrypted.status_code == 200
        assert decrypted.json()["payload"]["raw_input"] == "cat /opt/secrets/aws_credentials.txt"
        # the session keeps its virtual filesystem and event numbering
        assert client.post(f"/api/sessions/{sid}/terminal", json={"command": "history"}).json()["event"]["event_id"] == "EVT-004"
        report = client.get(f"/api/sessions/{sid}/report").json()
        assert report["cryptographic_evidence"]["integrity_verified"] is True and len(report["timeline"]) == 4


def test_api_returns_503_when_redis_is_down(redis_app: FakeUpstash) -> None:
    with TestClient(app_module.app) as client:
        assert client.get("/api/dashboard/state").status_code == 200
        redis_app.fail = True
        app_module.state_sync._last_check = 0
        resp = client.get("/api/dashboard/state")
        assert resp.status_code == 503 and "unavailable" in resp.json()["detail"]
        assert client.post("/api/sessions", json={}).status_code == 503
        assert client.get("/").status_code == 200  # the page itself still loads
