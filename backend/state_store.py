"""Shared application state for multi-instance / serverless deployments (e.g. Vercel).

Locally the app keeps everything in process memory (`MemoryStore`). On serverless platforms each
request may land on a different short-lived instance, so the whole MirageNet state (sessions,
canary hits, sealed evidence, login tokens) is kept in Upstash Redis over its REST API
(`UpstashStore`) and synchronised around every API request by `StateSync`:

* reads refresh the local copy only when the shared version number changed;
* writes take a distributed lock, reload, run the handler, and save the result atomically;
* the evidence keys (AES-256 + Ed25519 seed) are shared by every instance, so evidence sealed on
  one instance verifies and decrypts on another.
"""

from __future__ import annotations

import asyncio
import base64
import json
import os
import secrets
import time
from collections.abc import AsyncIterator, Callable, Mapping
from contextlib import asynccontextmanager
from typing import Any, NamedTuple

import httpx
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .canary import CanaryMonitor
from .crypto_evidence import EvidenceVault, RBACManager
from .honeypot import HoneypotEnvironment

STATE_FORMAT = 1


class StateStoreError(RuntimeError):
    """The shared state backend could not be reached or used."""


class Components(NamedTuple):
    canary: CanaryMonitor
    env: HoneypotEnvironment
    vault: EvidenceVault
    rbac: RBACManager


class Limits(NamedTuple):
    max_sessions: int = 40
    max_events_per_session: int = 150
    max_evidence: int = 500
    max_audit: int = 300
    max_triggers: int = 300


def export_components(c: Components) -> dict[str, Any]:
    return {
        "format": STATE_FORMAT,
        "honeypot": c.env.export_state(),
        "canary": c.canary.export_state(),
        "evidence": c.vault.export_state(),
        "rbac": c.rbac.export_state(),
    }


def import_components(c: Components, data: Mapping[str, Any]) -> None:
    c.env.import_state(data.get("honeypot", {}))
    c.canary.import_state(data.get("canary", {}))
    c.vault.import_state(data.get("evidence", {}))
    c.rbac.import_state(data.get("rbac", {}))


def prune_components(c: Components, limits: Limits) -> None:
    c.env.prune(limits.max_sessions, limits.max_events_per_session)
    c.canary.prune(set(c.env.sessions), limits.max_triggers)
    c.vault.prune(limits.max_evidence, limits.max_audit)
    c.rbac.prune_expired()


def _dump(data: Mapping[str, Any]) -> str:
    return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def derive_keys(secret: str) -> tuple[bytes, bytes]:
    """Derive the AES-256 key and Ed25519 seed from one deployment secret."""
    material = HKDF(algorithm=hashes.SHA256(), length=64, salt=b"miragenet-evidence-v1", info=b"keys").derive(
        secret.encode("utf-8")
    )
    return material[:32], material[32:]


# ---------------------------------------------------------------------------
# Stores
# ---------------------------------------------------------------------------
class MemoryStore:
    """Single-process store: the live Python objects are the state. Used for local runs and tests."""

    kind = "memory"
    shared = False


class UpstashStore:
    """Upstash Redis over its REST API (works from serverless functions, no persistent sockets)."""

    kind = "redis"
    shared = True

    _RELEASE_SCRIPT = "if redis.call('get', KEYS[1]) == ARGV[1] then return redis.call('del', KEYS[1]) else return 0 end"

    def __init__(
        self,
        url: str,
        token: str,
        prefix: str = "miragenet",
        transport: httpx.AsyncBaseTransport | None = None,
        lock_timeout: float = 8.0,
    ) -> None:
        self.url = url.rstrip("/")
        self._token = token
        self._transport = transport
        self._lock_timeout = lock_timeout
        self.state_key = f"{prefix}:state"
        self.version_key = f"{prefix}:version"
        self.lock_key = f"{prefix}:lock"
        self.keys_key = f"{prefix}:keys"
        self._clients: dict[int, httpx.AsyncClient] = {}

    def _client(self) -> httpx.AsyncClient:
        # An AsyncClient is bound to the event loop that created it; keep one per loop.
        loop_id = id(asyncio.get_running_loop())
        client = self._clients.get(loop_id)
        if client is None:
            client = httpx.AsyncClient(
                base_url=self.url,
                headers={"Authorization": f"Bearer {self._token}"},
                timeout=httpx.Timeout(8.0),
                transport=self._transport,
            )
            self._clients = {loop_id: client}
        return client

    async def _post(self, path: str, body: Any) -> Any:
        try:
            resp = await self._client().post(path, json=body)
        except httpx.HTTPError as exc:
            raise StateStoreError(f"Redis request failed: {exc.__class__.__name__}") from exc
        try:
            payload = resp.json()
        except ValueError as exc:
            raise StateStoreError(f"Redis returned HTTP {resp.status_code}") from exc
        if isinstance(payload, dict) and "error" in payload:
            raise StateStoreError(f"Redis error: {payload['error']}")
        if resp.status_code >= 400:
            raise StateStoreError(f"Redis returned HTTP {resp.status_code}")
        return payload

    async def command(self, *args: Any) -> Any:
        return (await self._post("/", [str(a) for a in args]))["result"]

    async def multi_exec(self, *commands: list[Any]) -> list[Any]:
        results = await self._post("/multi-exec", [[str(a) for a in cmd] for cmd in commands])
        for item in results:
            if "error" in item:
                raise StateStoreError(f"Redis transaction error: {item['error']}")
        return [item["result"] for item in results]

    async def get_version(self) -> int:
        value = await self.command("GET", self.version_key)
        return int(value) if value is not None else 0

    async def load(self) -> tuple[int, dict[str, Any] | None]:
        raw = await self.command("GET", self.state_key)
        if raw is None:
            return 0, None
        blob = json.loads(raw)
        return int(blob["version"]), blob["state"]

    async def save(self, version: int, state_json: str) -> None:
        blob = f'{{"version":{version},"state":{state_json}}}'
        await self.multi_exec(["SET", self.state_key, blob], ["SET", self.version_key, version])

    async def acquire_lock(self) -> str:
        token = secrets.token_hex(16)
        deadline = time.monotonic() + self._lock_timeout
        delay = 0.03
        while True:
            if await self.command("SET", self.lock_key, token, "NX", "PX", int(self._lock_timeout * 1000) + 2000) == "OK":
                return token
            if time.monotonic() > deadline:
                raise StateStoreError("Timed out waiting for the shared state lock")
            await asyncio.sleep(delay)
            delay = min(delay * 1.6, 0.25)

    async def release_lock(self, token: str) -> None:
        await self.command("EVAL", self._RELEASE_SCRIPT, 1, self.lock_key, token)

    async def get_or_create_keys(self) -> tuple[bytes, bytes]:
        fresh = json.dumps(
            {
                "aes": base64.b64encode(os.urandom(32)).decode("ascii"),
                "ed25519_seed": base64.b64encode(os.urandom(32)).decode("ascii"),
            }
        )
        await self.command("SET", self.keys_key, fresh, "NX")
        stored = json.loads(await self.command("GET", self.keys_key))
        return base64.b64decode(stored["aes"]), base64.b64decode(stored["ed25519_seed"])


def store_from_env(env: Mapping[str, str] | None = None, transport: httpx.AsyncBaseTransport | None = None):
    """Pick Upstash Redis when its REST credentials are configured, otherwise in-memory."""
    env = os.environ if env is None else env
    for url_var, token_var in (
        ("UPSTASH_REDIS_REST_URL", "UPSTASH_REDIS_REST_TOKEN"),
        ("KV_REST_API_URL", "KV_REST_API_TOKEN"),
    ):
        url, token = env.get(url_var), env.get(token_var)
        if url and token:
            return UpstashStore(url, token, prefix=env.get("MIRAGENET_REDIS_PREFIX", "miragenet"), transport=transport)
    return MemoryStore()


# ---------------------------------------------------------------------------
# Synchronisation around requests
# ---------------------------------------------------------------------------
class StateSync:
    READ_CACHE_SECONDS = 1.5

    def __init__(
        self,
        store: MemoryStore | UpstashStore,
        components: Callable[[], Components],
        seed: Callable[[Components], None] | None = None,
        limits: Limits = Limits(),
        secret: str | None = None,
    ) -> None:
        self.store = store
        self._components = components
        self._seed = seed
        self._limits = limits
        self._secret = os.environ.get("MIRAGENET_SECRET") if secret is None else secret
        self._lock = asyncio.Lock()
        self._lock_loop: int | None = None
        self.version = 0
        self._loaded_version: int | None = None
        self._last_check = 0.0
        self._keys: tuple[bytes, bytes] | None = None
        self._keyed_vault: EvidenceVault | None = None

    @property
    def storage_info(self) -> dict[str, Any]:
        return {"kind": self.store.kind, "shared": self.store.shared}

    def _local_lock(self) -> asyncio.Lock:
        loop_id = id(asyncio.get_running_loop())
        if self._lock_loop != loop_id:
            self._lock = asyncio.Lock()
            self._lock_loop = loop_id
        return self._lock

    async def _install_keys(self, c: Components) -> None:
        if self._keys is None:
            if self._secret:
                self._keys = derive_keys(self._secret)
            elif self.store.shared:
                self._keys = await self.store.get_or_create_keys()
        if self._keys and c.vault is not self._keyed_vault:
            c.vault.set_keys(*self._keys)
            self._keyed_vault = c.vault

    async def _refresh(self, c: Components, force: bool) -> int:
        """Bring the local copy up to date with the shared store. Returns the shared version."""
        now = time.monotonic()
        if not force and self._loaded_version is not None and now - self._last_check < self.READ_CACHE_SECONDS:
            return self.version
        remote_version = await self.store.get_version()
        self._last_check = now
        if remote_version != self._loaded_version:
            version, state = await self.store.load()
            if state is None:
                import_components(c, {})
            else:
                import_components(c, state)
            self._loaded_version = self.version = version
        return remote_version

    @asynccontextmanager
    async def request_scope(self, mutating: bool) -> AsyncIterator[None]:
        async with self._local_lock():
            c = self._components()
            await self._install_keys(c)

            if not self.store.shared:
                if not c.env.sessions and self._seed:
                    self._seed(c)
                    mutating = True
                yield
                if mutating:
                    self.version += 1
                return

            remote_version = await self._refresh(c, force=False)
            needs_seed = remote_version == 0 and self._seed is not None
            lock_token = await self.store.acquire_lock() if (mutating or needs_seed) else None
            try:
                if lock_token:
                    await self._refresh(c, force=True)
                    before = _dump(export_components(c))
                    if not c.env.sessions and self._seed:
                        self._seed(c)
                yield
                if lock_token:
                    prune_components(c, self._limits)
                    after = _dump(export_components(c))
                    if after != before:
                        new_version = max(self.version, self._loaded_version or 0) + 1
                        await self.store.save(new_version, after)
                        self._loaded_version = self.version = new_version
                        self._last_check = time.monotonic()
            finally:
                if lock_token:
                    await self.store.release_lock(lock_token)
