"""Inspect local prerequisites and install a self-contained copy of the review CLI."""

from __future__ import annotations

import hashlib
import io
import json
import os
import shutil
import sys
import tempfile
import zipfile
from pathlib import Path

from . import __version__
from .flow.review_io import read_regular_file_bytes_verified
from .paranoid_core import assert_no_symlink_components, is_link_or_junction

APP = Path(".kintsugi/bin/kintsugi-review.pyz")
_ENTRY = '''"""Kintsugi Harness portable review. Apache-2.0."""
import argparse
from reviewer.cli_review import register_review_parsers, handle_review_cli

parser = argparse.ArgumentParser(prog="kintsugi-review.pyz")
parser.set_defaults(portable=True)
parser.add_argument("--version", action="version", version="kintsugi-review {version}")
register_review_parsers(parser.add_subparsers(dest="command", required=True))
raise SystemExit(handle_review_cli(parser.parse_args()))
'''


def review_archive() -> bytes:
    """Package the same parser, evaluator and bounded reader, with no checkout paths."""
    flow = Path(__file__).parent / "flow"
    members = {"__main__.py": _ENTRY.format(version=__version__).encode(), "reviewer/__init__.py": b""}
    for name in ("review_io.py", "test_diff_ast.py", "cli_review.py"):
        members["reviewer/" + name] = read_regular_file_bytes_verified(flow / name)
    data = io.BytesIO()
    with zipfile.ZipFile(data, "w") as archive:
        for name, source in members.items():
            meta = zipfile.ZipInfo(name)  # A fixed timestamp makes a repeated setup a no-op.
            meta.create_system = 3
            archive.writestr(meta, source, compress_type=zipfile.ZIP_DEFLATED)
    return data.getvalue()


def _install(root: Path, data: bytes) -> None:
    dest = root / APP
    assert_no_symlink_components(dest, root)
    dest.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    assert_no_symlink_components(dest, root)
    # Publish the complete file without replacing a concurrent install or an unrelated file.
    fd, name = tempfile.mkstemp(dir=dest.parent)
    temp = Path(name)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        assert_no_symlink_components(dest, root)
        os.link(temp, dest)
    finally:
        temp.unlink(missing_ok=True)


def _tools(root: Path) -> dict:
    """Return origins only. A file found on PATH is not an execution attestation."""
    env_bin = root / ".venv" / ("Scripts" if os.name == "nt" else "bin")
    local = {"pytest": env_bin, "kintsugi-rs": root / APP.parent}
    tools = {"python": ".".join(map(str, sys.version_info[:3]))}
    names = ["git", "kintsugi-rs"]
    if any((root / f).is_file() for f in ("pyproject.toml", "pytest.ini", "setup.cfg")) or (root / "tests").is_dir():
        names.append("pytest")
    if (root / "Cargo.toml").is_file():
        names.extend(("rustc", "cargo"))
    if (root / "go.mod").is_file():
        names.append("go")
    if (root / "package.json").is_file():
        names.append("node")
        names.append(next((pm for lock, pm in (("pnpm-lock.yaml", "pnpm"), ("yarn.lock", "yarn"),
                                               ("bun.lock", "bun")) if (root / lock).is_file()), "npm"))
    for name in names:
        if name in local and shutil.which(name, path=str(local[name])):
            tools[name] = "project"
        else:
            tools[name] = "path" if shutil.which(name) else "missing"
    return tools


def project_tools(workspace: Path, *, install: bool = False) -> dict:
    if is_link_or_junction(workspace) or not workspace.is_dir():
        raise ValueError("INVALID_WORKSPACE")
    root = workspace.resolve(strict=True)
    dest = root / APP
    assert_no_symlink_components(dest, root)
    data = review_archive()
    state = "absent"
    if dest.exists():
        if not dest.is_file() or dest.stat().st_size != len(data) or read_regular_file_bytes_verified(dest) != data:
            raise ValueError("REVIEW_INSTALL_CONFLICT")
        state = "current"
    elif install:
        _install(root, data)
        if read_regular_file_bytes_verified(dest) != data:
            raise ValueError("REVIEW_INSTALL_MISMATCH")
        state = "installed"
    tools = _tools(root)
    repo = next((p for p in (root, *root.parents) if (p / ".git").exists()), None)
    git_mode = tools["git"] != "missing" and repo is not None
    cmd = "python3 -I " + APP.as_posix() if state != "absent" else "kintsugi"
    return {
        "ok": True, "version": __version__, "tools": tools,
        "git_marker": repo is not None,
        "review": {"state": state, "path": APP.as_posix(), "bytes": len(data),
                   "sha256": hashlib.sha256(data).hexdigest()},
        "next": cmd + (" review --staged" if git_mode else " review --files BEFORE.py AFTER.py"),
    }


def run_project_tools(args) -> int:
    try:
        if args.tool_id_pos is not None or args.save or args.path or args.tool_id:
            raise ValueError("USE_WORKSPACE_ONLY")
        result = project_tools(Path(args.workspace), install=args.tools_action == "setup")
    except (ValueError, OSError) as exc:
        result = {"ok": False, "error": str(exc) if isinstance(exc, ValueError) else "WORKSPACE_IO_ERROR"}
    print(json.dumps(result, indent=2))
    return int(not result["ok"])
