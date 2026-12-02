"""Virtual shell, decoy admin portal and canary hooks."""

from __future__ import annotations

import os
import subprocess

import pytest

from backend.canary import HONEYFILES, CanaryMonitor
from backend.honeypot import HoneypotEnvironment


@pytest.fixture
def env() -> HoneypotEnvironment:
    return HoneypotEnvironment(canary_monitor=CanaryMonitor())


@pytest.fixture
def sid(env: HoneypotEnvironment) -> str:
    return env.create_session("Unit-Tester").session_id


def run(env: HoneypotEnvironment, sid: str, cmd: str) -> dict:
    return env.execute_terminal_command(sid, cmd)


def test_navigation_and_paths(env: HoneypotEnvironment, sid: str) -> None:
    assert run(env, sid, "pwd")["output"] == "/home/admin"
    assert run(env, sid, "cd /opt/secrets")["cwd"] == "/opt/secrets"
    assert run(env, sid, "cd ..")["cwd"] == "/opt"
    assert run(env, sid, "cd ~")["cwd"] == "/home/admin"
    assert "No such directory" in run(env, sid, "cd /does/not/exist")["output"]
    assert run(env, sid, "pwd")["output"] == "/home/admin"
    assert run(env, sid, "ls /opt")["output"] == "secrets/"


@pytest.mark.parametrize(
    "cmd",
    [
        "cat /opt/secrets/aws_credentials.txt",
        "cat //opt/secrets/aws_credentials.txt",  # posixpath keeps a leading // — must not bypass
        "cat /opt/secrets/../secrets/./aws_credentials.txt",
        "head /opt/secrets/aws_credentials.txt",
        "tail -n 2 /opt/secrets/aws_credentials.txt",
        "less /opt/secrets/aws_credentials.txt",
        "more /opt/secrets/aws_credentials.txt",
        "grep aws /opt/secrets/aws_credentials.txt",
    ],
)
def test_every_read_path_trips_the_canary(env: HoneypotEnvironment, sid: str, cmd: str) -> None:
    result = run(env, sid, cmd)
    assert result["canary_trigger"] is not None, cmd
    assert result["canary_trigger"]["canary_id"] == "CNR-AWS-9041"


def test_relative_read_trips_canary(env: HoneypotEnvironment, sid: str) -> None:
    run(env, sid, "cd /var/www/app")
    result = run(env, sid, "cat .env")
    assert result["canary_trigger"]["canary_id"] == "CNR-ENV-5502"
    assert "DB_PASS" in result["output"]


def test_non_honeyfile_read_does_not_trip(env: HoneypotEnvironment, sid: str) -> None:
    assert run(env, sid, "cat /home/admin/notes.txt")["canary_trigger"] is None
    assert run(env, sid, "ls /opt/secrets")["canary_trigger"] is None


def test_head_and_tail_slice_lines(env: HoneypotEnvironment, sid: str) -> None:
    lines = HONEYFILES["/opt/secrets/aws_credentials.txt"].content.splitlines()
    assert run(env, sid, "head /opt/secrets/aws_credentials.txt")["output"] == "\n".join(lines[:10])
    assert run(env, sid, "tail /opt/secrets/aws_credentials.txt")["output"] == "\n".join(lines[-10:])
    assert run(env, sid, "tail -n 2 /opt/secrets/aws_credentials.txt")["output"] == "\n".join(lines[-2:])
    assert run(env, sid, "head -3 /opt/secrets/aws_credentials.txt")["output"] == "\n".join(lines[:3])
    assert run(env, sid, "head -n3 /opt/secrets/aws_credentials.txt")["output"] == "\n".join(lines[:3])


def test_reading_a_directory_or_missing_file(env: HoneypotEnvironment, sid: str) -> None:
    assert "Is a directory" in run(env, sid, "cat /opt/secrets")["output"]
    assert "No such file" in run(env, sid, "cat /nope.txt")["output"]
    assert run(env, sid, "cat")["output"] == "cat: missing file operand"


def test_touch_never_overwrites_a_honeyfile(env: HoneypotEnvironment, sid: str) -> None:
    original = HONEYFILES["/opt/secrets/aws_credentials.txt"].content
    run(env, sid, "touch /opt/secrets/aws_credentials.txt")
    assert run(env, sid, "cat /opt/secrets/aws_credentials.txt")["output"] == original


def test_mkdir_creates_a_navigable_directory(env: HoneypotEnvironment, sid: str) -> None:
    run(env, sid, "mkdir /tmp/stage")
    assert "stage/" in run(env, sid, "ls /tmp")["output"]
    assert run(env, sid, "cd /tmp/stage")["cwd"] == "/tmp/stage"
    assert run(env, sid, "ls")["output"] == ""  # empty dir, not "cannot access"
    assert "File exists" in run(env, sid, "mkdir /tmp/stage")["output"]
    run(env, sid, "touch loot.txt")
    assert run(env, sid, "ls")["output"] == "loot.txt"
    assert ".mirage_dir" not in run(env, sid, "find /tmp")["output"]


def test_find_respects_directory_boundaries(env: HoneypotEnvironment, sid: str) -> None:
    run(env, sid, "touch /optional.txt")
    output = run(env, sid, "find /opt")["output"]
    assert "/optional.txt" not in output
    assert "/opt/secrets/aws_credentials.txt" in output
    assert "No such file" in run(env, sid, "find /ghost")["output"]


def test_sessions_have_isolated_filesystems(env: HoneypotEnvironment, sid: str) -> None:
    other = env.create_session("Other").session_id
    run(env, sid, "touch /home/admin/mine.txt")
    assert "mine.txt" in run(env, sid, "ls")["output"]
    assert "mine.txt" not in run(env, other, "ls")["output"]


def test_history_and_echo(env: HoneypotEnvironment, sid: str) -> None:
    run(env, sid, "whoami")
    assert run(env, sid, "echo hi there")["output"] == "hi there"
    history = run(env, sid, "history")["output"]
    assert "1  whoami" in history and "echo hi there" in history


def test_unknown_and_egress_commands_are_simulated(env: HoneypotEnvironment, sid: str) -> None:
    assert "simulated" in run(env, sid, "rm -rf /")["output"]
    assert "Sinkhole" in run(env, sid, "curl https://evil.test")["output"]
    assert "Simulated" in run(env, sid, "sudo su -")["output"]


def test_no_real_os_execution(env: HoneypotEnvironment, sid: str, monkeypatch: pytest.MonkeyPatch) -> None:
    def forbidden(*_args, **_kwargs):
        raise AssertionError("the honeypot must never execute host commands")

    monkeypatch.setattr(subprocess, "Popen", forbidden)
    monkeypatch.setattr(subprocess, "run", forbidden)
    monkeypatch.setattr(os, "system", forbidden)
    for cmd in ["ls", "cat /etc/passwd", "rm -rf /", "curl http://x", "python -c 'print(1)'", "$(whoami)", "sudo reboot"]:
        run(env, sid, cmd)


def test_closed_session_rejects_commands(env: HoneypotEnvironment, sid: str) -> None:
    env.close_session(sid)
    with pytest.raises(RuntimeError):
        run(env, sid, "whoami")
    with pytest.raises(RuntimeError):
        env.execute_decoy_admin_action(sid, "a", "b")
    assert env.close_session(sid).status == "CLOSED"  # idempotent


def test_missing_session_raises_key_error(env: HoneypotEnvironment) -> None:
    with pytest.raises(KeyError):
        env.get_session("SES-NOPE")


@pytest.mark.parametrize(
    ("username", "password", "query", "sqli"),
    [
        ("admin' OR 1=1 --", "x", "", True),
        ("admin'--", "x", "", True),
        ("x", "x", "SELECT 1 UNION SELECT token FROM api_tokens", True),
        ("x", "x", "DROP TABLE users", True),
        ("operator", "my--strong--pass", "", False),  # '--' inside a password is not a SQL comment
        ("admin", "admin123", "", False),
        ("x", "y", "", False),
    ],
)
def test_decoy_admin_sqli_detection(env: HoneypotEnvironment, sid: str, username: str, password: str, query: str, sqli: bool) -> None:
    result = env.execute_decoy_admin_action(sid, username, password, query)
    assert result["sqli_detected"] is sqli


def test_decoy_admin_login_outcomes(env: HoneypotEnvironment, sid: str) -> None:
    assert env.execute_decoy_admin_action(sid, "admin", "admin123")["authenticated"] is True
    assert env.execute_decoy_admin_action(sid, "bob", "wrong")["authenticated"] is False
    rows = env.execute_decoy_admin_action(sid, "a", "b", "SELECT * FROM transactions")
    assert rows["table"] == "transactions" and len(rows["rows"]) == 2


def test_accessed_resources_are_deduplicated(env: HoneypotEnvironment, sid: str) -> None:
    for _ in range(3):
        env.execute_decoy_admin_action(sid, "a", "b", "SELECT * FROM users")
        run(env, sid, "cat /etc/passwd")
    resources = env.get_session(sid).accessed_resources
    assert len(resources) == len(set(resources))
