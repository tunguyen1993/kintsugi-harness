"""Signed Python command identity for private virtual environment paths."""

import sys

from kintsugi.runtime import replay_command


def test_interpreter_binding_preserves_privacy_and_rejects_drift(tmp_path, monkeypatch):
    a = tmp_path / "first"
    b = tmp_path / "second"
    a.write_bytes(b"interpreter one")
    b.write_bytes(a.read_bytes())
    monkeypatch.setattr(replay_command, "scrub_sensitive_text", lambda value: (
        ("/workspace/project", ["LOCAL_USER_PATH"]) if value in (str(a), str(b)) else (value, [])
    ))
    monkeypatch.setattr(sys, "executable", str(a))
    cmd = [sys.executable, "--version"]
    record = replay_command.signed_argv(cmd)
    assert str(a) not in repr(record)
    assert replay_command.replay_argv(record) == cmd
    assert replay_command.replay_argv(replay_command.signed_argv(record)) is None
    assert replay_command.replay_argv(replay_command.signed_argv(cmd + [str(b)])) is None
    monkeypatch.setattr(sys, "executable", str(b))
    assert replay_command.replay_argv(record) is None
    monkeypatch.setattr(sys, "executable", str(a))
    a.write_bytes(b"interpreter two")
    assert replay_command.replay_argv(record) is None


def test_plain_argv_roundtrip_and_old_redaction():
    cmd = ["python3", "--version"]
    assert replay_command.signed_argv(cmd) == cmd
    assert replay_command.replay_argv(cmd) == cmd
    assert replay_command.replay_argv(["/workspace/project", "--version"]) is None
