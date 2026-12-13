"""Offline project tooling, including the real standalone archive."""

import hashlib
import json
import os
import subprocess
import sys
import zipfile

import pytest

from kintsugi import __version__
from kintsugi.cli import main
from kintsugi.project_tools import APP, project_tools


def test_doctor_finds_project_tools_without_running_them(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("PATH", "")
    (tmp_path / "tests").mkdir()
    (tmp_path / "Cargo.toml").touch()
    (tmp_path / "package.json").touch()
    (tmp_path / "pnpm-lock.yaml").touch()
    exe = tmp_path / ".venv" / ("Scripts/pytest.exe" if os.name == "nt" else "bin/pytest")
    exe.parent.mkdir(parents=True)
    exe.write_text("#!/bin/sh\nexit 99\n")
    exe.chmod(0o700)
    assert main(["tools", "doctor", "--workspace", str(tmp_path)]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["tools"]["pytest"] == "project"
    assert all(report["tools"][name] == "missing" for name in ("git", "cargo", "rustc", "pnpm", "node"))
    assert report["review"]["state"] == "absent" and "--files" in report["next"]
    assert not (tmp_path / ".kintsugi").exists()
    assert str(tmp_path) not in json.dumps(report)


def test_setup_standalone_review_no_site_no_git(tmp_path, capsys):
    root = tmp_path / "project with spaces"
    root.mkdir()
    assert main(["tools", "setup", "--workspace", str(root)]) == 0
    result = json.loads(capsys.readouterr().out)
    app = root / APP
    old_stat = app.stat()
    assert result["review"]["state"] == "installed"
    assert result["review"]["sha256"] == hashlib.sha256(app.read_bytes()).hexdigest()
    assert project_tools(root, install=True)["review"]["state"] == "current"
    assert app.stat().st_mtime_ns == old_stat.st_mtime_ns
    assert not (root / ".git").exists() and not (root / ".kintsugi/scars.json").exists()
    with zipfile.ZipFile(app) as z:
        assert set(z.namelist()) == {"__main__.py", "reviewer/__init__.py", "reviewer/cli_review.py",
                                     "reviewer/test_diff_ast.py", "reviewer/review_io.py"}
    moved = tmp_path / "only.pyz"
    app.rename(moved)
    def run(*argv):
        return subprocess.run([sys.executable, "-I", "-S", str(moved), *argv], cwd=tmp_path,
                              env=dict(os.environ, PATH=""), capture_output=True, text=True, timeout=15)
    assert run("--version").stdout.strip() == "kintsugi-review " + __version__
    demo = run("demo")
    assert demo.returncode == 0 and demo.stdout.count("unittest PASS") == 4
    assert "review --files" in demo.stdout
    (tmp_path / "old.py").write_text("def test_case(): assert total(9) == 2\n")
    (tmp_path / "new.py").write_text("def test_case(): assert total(9) == 5\n")
    outcome = run("review", "--files", "old.py", "new.py", "--strict", "--format", "json")
    assert outcome.returncode == 1 and "total(" not in outcome.stdout
    assert json.loads(outcome.stdout)["summary"]["finding_counts"] == {"EXPECTATION_CHANGED": 1}


def test_setup_refuses_conflicts_and_linked_destination(tmp_path):
    root = tmp_path / "root"
    dest = root / APP
    dest.parent.mkdir(parents=True)
    dest.write_bytes(b"other application")
    with pytest.raises(ValueError, match="CONFLICT"):
        project_tools(root, install=True)
    assert dest.read_bytes() == b"other application"
    outside = tmp_path / "other"
    dest.parent.rename(outside)
    dest.parent.symlink_to(outside, target_is_directory=True)
    with pytest.raises(PermissionError):
        project_tools(root, install=True)
    assert (outside / dest.name).read_bytes() == b"other application"


def test_doctor_suggests_staged_review_in_worktree(tmp_path, monkeypatch):
    (tmp_path / ".git").write_text("gitdir: ../external\n")
    monkeypatch.setattr("kintsugi.project_tools.shutil.which", lambda name, **kw: "git" if name == "git" else None)
    report = project_tools(tmp_path)
    assert report["git_marker"] and report["next"] == "kintsugi review --staged"
