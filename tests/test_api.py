"""FastAPI endpoints, scenarios, RBAC over HTTP and the WebSocket stream."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

import backend.app as app_module
from tests.conftest import ADMIN, ANALYST, AUDITOR, login


def terminal(client: TestClient, sid: str, cmd: str):
    return client.post(f"/api/sessions/{sid}/terminal", json={"command": cmd})


# ---------------- static & hardening ----------------
def test_frontend_is_served(client: TestClient) -> None:
    index = client.get("/")
    assert index.status_code == 200 and "MirageNet" in index.text
    for asset in ("/static/app.js", "/static/styles.css"):
        assert client.get(asset).status_code == 200


def test_no_open_cors(client: TestClient) -> None:
    resp = client.get("/api/dashboard/state", headers={"Origin": "https://evil.example"})
    assert resp.status_code == 200
    assert "access-control-allow-origin" not in {k.lower() for k in resp.headers}
    preflight = client.options(
        "/api/sessions",
        headers={"Origin": "https://evil.example", "Access-Control-Request-Method": "POST"},
    )
    assert "access-control-allow-origin" not in {k.lower() for k in preflight.headers}


def test_frontend_has_no_html_injection_sinks() -> None:
    source = (app_module.FRONTEND_DIR / "app.js").read_text(encoding="utf-8")
    for sink in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval("):
        assert sink not in source, sink


def test_lifespan_creates_demo_session(client: TestClient) -> None:
    sessions = client.get("/api/dashboard/state").json()["sessions"]
    assert [s["tester_label"] for s in sessions] == ["Demo-Security-Tester"]


# ---------------- sessions ----------------
@pytest.mark.parametrize(
    "body",
    [
        {"tester_label": "x", "source_ip": "not-an-ip"},
        {"tester_label": "x", "source_ip": "999.1.1.1"},
        {"tester_label": "   ", "source_ip": "10.0.0.1"},
        {"tester_label": "", "source_ip": "10.0.0.1"},
        {"tester_label": "x" * 81},
    ],
)
def test_create_session_validation(client: TestClient, body: dict) -> None:
    assert client.post("/api/sessions", json=body).status_code == 422


def test_create_session_accepts_ipv6_and_normalises(client: TestClient) -> None:
    resp = client.post("/api/sessions", json={"tester_label": "  v6  ", "source_ip": "2001:DB8::1"})
    assert resp.status_code == 200
    sid = resp.json()["session_id"]
    session = next(s for s in client.get("/api/dashboard/state").json()["sessions"] if s["session_id"] == sid)
    assert session["source_ip"] == "2001:db8::1"
    assert session["tester_label"] == "v6"


@pytest.mark.parametrize(
    ("method", "path", "body"),
    [
        ("post", "/api/sessions/SES-MISSING/terminal", {"command": "ls"}),
        ("post", "/api/sessions/SES-MISSING/decoy-admin", {"username": "a"}),
        ("post", "/api/sessions/SES-MISSING/scenario", {"scenario_id": "recon"}),
        ("post", "/api/sessions/SES-MISSING/close", None),
        ("get", "/api/sessions/SES-MISSING/report", None),
        ("get", "/api/canary/beacon/CNR-AWS-9041?session_id=SES-MISSING", None),
    ],
)
def test_missing_session_returns_404(client: TestClient, method: str, path: str, body: dict | None) -> None:
    resp = getattr(client, method)(path, json=body) if body is not None else getattr(client, method)(path)
    assert resp.status_code == 404
    assert "not found" in resp.json()["detail"]


def test_closed_session_is_read_only(client: TestClient, session_id: str) -> None:
    assert client.post(f"/api/sessions/{session_id}/close").json()["status"] == "CLOSED"
    assert terminal(client, session_id, "whoami").status_code == 409
    assert client.post(f"/api/sessions/{session_id}/decoy-admin", json={"username": "a"}).status_code == 409
    assert client.post(f"/api/sessions/{session_id}/scenario", json={"scenario_id": "recon"}).status_code == 409
    assert client.get(f"/api/canary/beacon/CNR-AWS-9041?session_id={session_id}").status_code == 409
    assert client.get(f"/api/sessions/{session_id}/report").status_code == 200  # still reportable


def test_command_length_limits(client: TestClient, session_id: str) -> None:
    assert terminal(client, session_id, "").status_code == 422
    assert terminal(client, session_id, "a" * 2049).status_code == 422
    assert terminal(client, session_id, "a" * 2048).status_code == 200


# ---------------- terminal & events ----------------
def test_terminal_event_is_scored_and_sealed(client: TestClient, session_id: str) -> None:
    data = terminal(client, session_id, "cat /opt/secrets/aws_credentials.txt").json()
    assert data["terminal"]["canary_trigger"]["canary_id"] == "CNR-AWS-9041"
    event = data["event"]
    assert event["mitre_id"] == "T1552.001" and event["risk_level"] == "CRITICAL"
    assert event["target_node"] == "honeyfile-vault"
    assert event["evidence_id"] == "EVD-0001" and len(event["record_hash"]) == 64

    plain = terminal(client, session_id, "whoami").json()["event"]
    assert plain["target_node"] == "virtual-server"
    assert plain["event_id"] == "EVT-002"


def test_admin_probe_with_sqli_username_is_scored_as_sqli(client: TestClient, session_id: str) -> None:
    """Regression: the payload sat in the username while a query ran, but the event was scored LOW."""
    resp = client.post(
        f"/api/sessions/{session_id}/decoy-admin",
        json={"username": "admin' OR 1=1 --", "password": "pw", "query": "SELECT * FROM api_tokens"},
    ).json()
    assert resp["admin_result"]["sqli_detected"] is True
    assert resp["event"]["mitre_id"] == "T1190"
    assert resp["event"]["target_node"] == "synthetic-db"


def test_admin_password_never_reaches_events_or_evidence(client: TestClient, session_id: str) -> None:
    secret = "hunter2-should-never-leak"
    for query in ("", "SELECT * FROM users"):
        resp = client.post(
            f"/api/sessions/{session_id}/decoy-admin", json={"username": "op", "password": secret, "query": query}
        ).json()
        assert secret not in str(resp["event"])
    token = login(client, ADMIN)
    for rec in client.get("/api/dashboard/state").json()["evidence_records"]:
        payload = client.get(f"/api/evidence/{rec['evidence_id']}/decrypt", headers={"X-Auth-Token": token}).json()
        assert secret not in str(payload)
    assert secret not in client.get(f"/api/sessions/{session_id}/report").text


# ---------------- scenarios ----------------
@pytest.mark.parametrize(
    ("scenario", "steps", "expected_mitre"),
    [
        ("recon", 4, {"T1082"}),
        ("canary_exfil", 3, {"T1082", "T1552.001"}),
        ("sqli_admin", 2, {"T1190"}),
        ("privesc", 3, {"T1548", "T1552.001"}),
    ],
)
def test_scenarios(client: TestClient, session_id: str, scenario: str, steps: int, expected_mitre: set[str]) -> None:
    data = client.post(f"/api/sessions/{session_id}/scenario", json={"scenario_id": scenario}).json()
    assert data["steps_executed"] == steps and data["completed"] is True
    assert {r["event"]["mitre_id"] for r in data["results"]} == expected_mitre


def test_unknown_scenario(client: TestClient, session_id: str) -> None:
    assert client.post(f"/api/sessions/{session_id}/scenario", json={"scenario_id": "nope"}).status_code == 400


# ---------------- canary beacon ----------------
def test_beacon_records_event_against_session(client: TestClient, session_id: str) -> None:
    data = client.get(f"/api/canary/beacon/CNR-SSH-7720?session_id={session_id}").json()
    assert data["trigger"]["mechanism"] == "canary_tracking_url"
    assert data["event"]["mitre_id"] == "T1552.001"
    assert data["event"]["risk_score"] == 92
    assert client.get(f"/api/canary/beacon/CNR-BOGUS?session_id={session_id}").status_code == 404


def test_beacon_without_any_active_session(client: TestClient) -> None:
    for s in client.get("/api/dashboard/state").json()["sessions"]:
        client.post(f"/api/sessions/{s['session_id']}/close")
    assert client.get("/api/canary/beacon/CNR-AWS-9041").status_code == 404


# ---------------- auth & evidence ----------------
def test_login_errors(client: TestClient) -> None:
    assert client.post("/api/auth/login", json={"username": "soc_admin", "password": "nope"}).status_code == 401
    assert client.post("/api/auth/login", json={"username": "soc_admin"}).status_code == 422
    assert client.post("/api/auth/login", json={"username": "", "password": "x"}).status_code == 422


def test_decrypt_rbac_over_http(client: TestClient, session_id: str) -> None:
    ev_id = terminal(client, session_id, "whoami").json()["event"]["evidence_id"]
    url = f"/api/evidence/{ev_id}/decrypt"
    assert client.get(url).status_code == 403
    assert client.get(url, headers={"X-Auth-Token": "forged"}).status_code == 403
    assert client.get(url, headers={"X-Auth-Token": login(client, ANALYST)}).status_code == 403
    assert client.get(url, headers={"X-Auth-Token": login(client, AUDITOR)}).status_code == 403

    admin = login(client, ADMIN)
    ok = client.get(url, headers={"X-Auth-Token": admin})
    assert ok.status_code == 200 and ok.json()["payload"]["raw_input"] == "whoami"
    assert client.get("/api/evidence/EVD-9999/decrypt", headers={"X-Auth-Token": admin}).status_code == 404

    audit = client.get("/api/dashboard/state").json()["audit_log"]
    assert any(a["action"] == "DECRYPT_EVIDENCE" and a["actor"] == "soc_admin" for a in audit)

    assert client.post("/api/auth/logout", headers={"X-Auth-Token": admin}).json() == {"logged_out": True}
    assert client.get(url, headers={"X-Auth-Token": admin}).status_code == 403


def test_tampered_vault_blocks_decrypt_with_400(client: TestClient, session_id: str) -> None:
    ev_id = terminal(client, session_id, "whoami").json()["event"]["evidence_id"]
    app_module.evidence_vault._records[0]["ciphertext_b64"] = "dGFtcGVyZWQ="
    verify = client.get("/api/evidence/verify").json()
    assert verify["integrity_ok"] is False
    resp = client.get(f"/api/evidence/{ev_id}/decrypt", headers={"X-Auth-Token": login(client, ADMIN)})
    assert resp.status_code == 400 and "integrity" in resp.json()["detail"]
    report = client.get(f"/api/sessions/{session_id}/report").json()
    assert report["cryptographic_evidence"]["integrity_verified"] is False


# ---------------- report ----------------
def test_incident_report(client: TestClient, session_id: str) -> None:
    empty = client.get(f"/api/sessions/{session_id}/report").json()
    assert empty["overall_risk_level"] == "LOW" and empty["timeline"] == []

    client.post(f"/api/sessions/{session_id}/scenario", json={"scenario_id": "canary_exfil"})
    client.post(f"/api/sessions/{session_id}/scenario", json={"scenario_id": "sqli_admin"})
    report = client.get(f"/api/sessions/{session_id}/report").json()
    assert report["report_id"] == f"RPT-{session_id}"
    assert report["overall_risk_level"] == "CRITICAL"
    assert len(report["timeline"]) == 5
    assert len(report["canary_triggers"]) == 1
    assert any(t.startswith("T1190") for t in report["mitre_attack_techniques"])
    assert len(report["recommendations"]) == len(set(report["recommendations"]))
    crypto = report["cryptographic_evidence"]
    assert crypto["total_sealed_records"] == 5 and crypto["integrity_verified"] is True
    assert crypto["public_key_pem"].startswith("-----BEGIN PUBLIC KEY-----")


def test_reports_are_scoped_to_their_session(client: TestClient, session_id: str) -> None:
    other = client.post("/api/sessions", json={}).json()["session_id"]
    terminal(client, other, "cat /opt/secrets/aws_credentials.txt")
    report = client.get(f"/api/sessions/{session_id}/report").json()
    assert report["timeline"] == [] and report["canary_triggers"] == []


# ---------------- dashboard & websocket ----------------
def test_dashboard_snapshot_shape(client: TestClient, session_id: str) -> None:
    terminal(client, session_id, "whoami")
    snap = client.get("/api/dashboard/state").json()
    assert set(snap) == {
        "sessions", "events", "canary_triggers", "honeyfiles", "evidence_records", "integrity", "audit_log",
        "version", "storage",
    }
    assert snap["storage"] == {"kind": "memory", "shared": False}
    # polling with the current version returns a tiny "unchanged" reply
    assert client.get(f"/api/dashboard/state?since={snap['version']}").json() == {"unchanged": True, "version": snap["version"]}
    assert "sessions" in client.get("/api/dashboard/state?since=-1").json()
    assert len(snap["honeyfiles"]) == 5
    session = next(s for s in snap["sessions"] if s["session_id"] == session_id)
    assert session["event_count"] == 1 and session["max_risk_score"] == 32
    # ciphertext metadata only: the snapshot must not leak decrypted payloads
    assert "raw_input" not in snap["evidence_records"][0]


def test_websocket_streams_state_and_events(client: TestClient, session_id: str) -> None:
    with client.websocket_connect("/ws/soc") as ws:
        first = ws.receive_json()
        assert first["type"] == "state_update"
        assert any(s["session_id"] == session_id for s in first["state"]["sessions"])

        terminal(client, session_id, "cat /var/www/app/.env")
        msg = ws.receive_json()
        assert msg["type"] == "security_event"
        assert msg["event"]["canary_trigger"]["canary_id"] == "CNR-ENV-5502"
        assert msg["state"]["canary_triggers"][-1]["canary_id"] == "CNR-ENV-5502"

        client.post("/api/sessions", json={})
        assert ws.receive_json()["type"] == "state_update"
    assert app_module.ws_manager.active_connections == []
