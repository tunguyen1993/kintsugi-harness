"""Bounded file reads and test identification shared by FlowEngine and portable review."""

from __future__ import annotations

import os
import stat
from pathlib import Path
from typing import Any, List, Optional

MAX_LEAK_SCAN_BYTES = 32 * 1024 * 1024


def _read_fd_bounded(fd: int, max_bytes: int, label: Any) -> bytes:
    f_st = os.fstat(fd)
    if not stat.S_ISREG(f_st.st_mode):
        raise PermissionError(f"NOT_REGULAR_FILE:{label}")
    if f_st.st_size > max_bytes:
        raise ValueError(f"FILE_TOO_LARGE:{f_st.st_size}:{label}")
    chunks: List[bytes] = []
    total = 0
    while True:
        blk = os.read(fd, 65536)
        if not blk:
            break
        total += len(blk)
        if total > max_bytes:
            raise ValueError(f"FILE_TOO_LARGE:{total}:{label}")
        chunks.append(blk)
    return b"".join(chunks)


def read_regular_file_bytes_verified(path: Path | str, max_bytes: int = MAX_LEAK_SCAN_BYTES) -> bytes:
    p = Path(path)
    try:
        pre_st = os.lstat(str(p))
    except OSError as exc:
        raise PermissionError(f"SYMLINK_OR_MISSING:{p}") from exc
    if stat.S_ISLNK(pre_st.st_mode) or not stat.S_ISREG(pre_st.st_mode):
        raise PermissionError(f"SYMLINK_OR_NON_REGULAR:{p}")
    if pre_st.st_size > max_bytes:
        raise ValueError(f"FILE_TOO_LARGE:{pre_st.st_size}:{p}")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    fd = os.open(str(p), flags)
    try:
        f_st = os.fstat(fd)
        if not stat.S_ISREG(f_st.st_mode) or (pre_st.st_dev, pre_st.st_ino) != (f_st.st_dev, f_st.st_ino):
            raise PermissionError(f"TOCTOU_IDENTITY_MISMATCH:{p}")
        return _read_fd_bounded(fd, max_bytes, p)
    finally:
        os.close(fd)


def detect_test_language(rel_path: str, src: str) -> Optional[str]:
    norm = rel_path.replace("\\", "/").lower()
    name = norm.rsplit("/", 1)[-1]
    if (name.startswith("test_") and name.endswith(".py")) or name.endswith("_test.py"):
        return "python"
    if name.endswith(".rs") and (
        "/tests/" in norm or norm.startswith("tests/") or name.endswith("_test.rs")
        or "#[test]" in src or "#[tokio::test]" in src
    ):
        return "rust"
    if any(name.endswith(f".{k}.{ext}") for k in ("test", "spec") for ext in ("js", "ts", "jsx", "tsx", "mjs", "cjs")):
        return "jsts"
    if name.endswith((".t.sol", "_test.sol", ".test.sol")) or (
        (norm.startswith("test/") or "/test/" in norm) and name.endswith(".sol")
    ):
        return "solidity"
    if name.endswith("_test.go"):
        return "go"
    return None
