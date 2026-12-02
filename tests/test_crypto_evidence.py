"""Evidence vault (AES-256-GCM + SHA-256 chain + Ed25519) and RBAC."""

from __future__ import annotations

import base64

import pytest

from backend.crypto_evidence import EvidenceVault, RBACManager


def sealed_vault(n: int = 4) -> EvidenceVault:
    vault = EvidenceVault()
    for i in range(n):
        vault.seal_evidence(f"SES-{i % 2}", {"event_type": "terminal_command", "risk_level": "LOW", "i": i})
    return vault


def failure_reasons(vault: EvidenceVault) -> list[str]:
    return [f["reason"] for f in vault.verify_chain()["failures"]]


def test_chain_links_and_roundtrip() -> None:
    vault = sealed_vault(4)
    records = vault.list_records()
    assert records[0]["prev_hash"] == "0" * 64
    for prev, cur in zip(records, records[1:]):
        assert cur["prev_hash"] == prev["record_hash"]
    report = vault.verify_chain()
    assert report == {**report, "integrity_ok": True, "verified_records": 4, "total_records": 4, "failures": []}
    assert vault.decrypt_evidence("EVD-0003", actor="tester")["i"] == 2
    assert len(vault.list_records("SES-1")) == 2


def test_ciphertext_hides_plaintext_and_uses_fresh_nonces() -> None:
    vault = EvidenceVault()
    a = vault.seal_evidence("S", {"secret": "needle-value"})
    b = vault.seal_evidence("S", {"secret": "needle-value"})
    assert a["nonce_b64"] != b["nonce_b64"]
    assert a["ciphertext_b64"] != b["ciphertext_b64"]
    assert b"needle-value" not in base64.b64decode(a["ciphertext_b64"])
    assert len(base64.b64decode(a["nonce_b64"])) == 12


@pytest.mark.parametrize(
    ("field", "value", "reason"),
    [
        ("ciphertext_b64", base64.b64encode(b"forged-bytes").decode(), "SHA-256 payload hash mismatch"),
        ("session_id", "SES-FORGED", "SHA-256 payload hash mismatch"),
        ("timestamp", "2020-01-01T00:00:00+00:00", "SHA-256 payload hash mismatch"),
        ("prev_hash", "f" * 64, "Hash chain break (prev_hash mismatch)"),
        ("signature_b64", base64.b64encode(b"\x00" * 64).decode(), "Ed25519 signature invalid"),
    ],
)
def test_tampering_is_detected(field: str, value: str, reason: str) -> None:
    vault = sealed_vault(3)
    vault._records[1][field] = value
    assert reason in failure_reasons(vault)
    assert vault.verify_chain()["integrity_ok"] is False
    with pytest.raises(ValueError, match="integrity"):
        vault.decrypt_evidence("EVD-0001", actor="soc_admin")


def test_recomputed_hash_without_private_key_fails_signature() -> None:
    """An attacker who edits ciphertext and recomputes the SHA-256 still cannot forge Ed25519."""
    import hashlib

    vault = sealed_vault(1)
    rec = vault._records[0]
    rec["ciphertext_b64"] = base64.b64encode(b"attacker data").decode()
    rec["record_hash"] = hashlib.sha256(
        f"{rec['prev_hash']}|{rec['session_id']}|{rec['timestamp']}|{rec['ciphertext_b64']}".encode()
    ).hexdigest()
    assert failure_reasons(vault) == ["Ed25519 signature invalid"]


def test_deleting_or_reordering_records_breaks_the_chain() -> None:
    vault = sealed_vault(4)
    del vault._records[1]
    assert not vault.verify_chain()["integrity_ok"]

    vault = sealed_vault(4)
    vault._records[1], vault._records[2] = vault._records[2], vault._records[1]
    assert not vault.verify_chain()["integrity_ok"]


def test_decrypt_unknown_record_and_audit_trail() -> None:
    vault = sealed_vault(1)
    with pytest.raises(KeyError):
        vault.decrypt_evidence("EVD-9999", actor="soc_admin")
    vault.decrypt_evidence("EVD-0001", actor="soc_admin")
    actions = [(a["actor"], a["action"], a["target"]) for a in vault.get_audit_log()]
    assert ("system", "SEAL_EVIDENCE", "EVD-0001") in actions
    assert ("soc_admin", "DECRYPT_EVIDENCE", "EVD-0001") in actions


def test_different_vault_keys_cannot_read_each_other() -> None:
    a, b = EvidenceVault(), EvidenceVault()
    rec = a.seal_evidence("S", {"x": 1})
    b._records.append(dict(rec))
    # b's Ed25519 key never signed this record, so integrity fails before any decryption
    with pytest.raises(ValueError):
        b.decrypt_evidence(rec["evidence_id"], actor="x")


# ---------------- RBAC ----------------
@pytest.fixture(scope="module")
def rbac() -> RBACManager:
    return RBACManager()


def test_authentication(rbac: RBACManager) -> None:
    assert rbac.authenticate("soc_admin", "wrong") is None
    assert rbac.authenticate("ghost", "MirageAdmin!2026") is None
    assert rbac.authenticate("SOC_ADMIN", "MirageAdmin!2026") is None
    admin = rbac.authenticate("soc_admin", "MirageAdmin!2026")
    assert admin and admin["role"] == "admin" and len(admin["token"]) >= 24


def test_password_storage_is_salted_pbkdf2() -> None:
    first, second = RBACManager._hash_pw("same"), RBACManager._hash_pw("same")
    assert first != second
    assert "same" not in first


@pytest.mark.parametrize(
    ("username", "password", "can_decrypt", "can_manage"),
    [
        ("soc_admin", "MirageAdmin!2026", True, True),
        ("analyst_1", "MirageAnalyst!2026", False, True),
        ("auditor_1", "MirageAudit!2026", False, False),
    ],
)
def test_role_matrix(rbac: RBACManager, username: str, password: str, can_decrypt: bool, can_manage: bool) -> None:
    token = rbac.authenticate(username, password)["token"]
    for permission, allowed in [
        ("decrypt_evidence", can_decrypt),
        ("manage_sessions", can_manage),
        ("verify_evidence", True),
        ("export_report", True),
    ]:
        if allowed:
            assert rbac.check_permission(token, permission)["username"] == username
        else:
            with pytest.raises(PermissionError):
                rbac.check_permission(token, permission)


def test_unauthenticated_and_logout(rbac: RBACManager) -> None:
    assert rbac.check_permission(None, "verify_evidence")["role"] == "analyst"
    with pytest.raises(PermissionError):
        rbac.check_permission(None, "decrypt_evidence")
    with pytest.raises(PermissionError):
        rbac.check_permission("forged-token", "decrypt_evidence")
    token = rbac.authenticate("soc_admin", "MirageAdmin!2026")["token"]
    assert rbac.logout(token) is True
    assert rbac.logout(token) is False
    with pytest.raises(PermissionError):
        rbac.check_permission(token, "decrypt_evidence")
