"""Keep private interpreter paths out of signed commands while preserving replay identity."""

from __future__ import annotations

import hashlib
import os
import sys
from typing import List, Optional, Sequence

from kintsugi.outbound_dlp import scrub_sensitive_text

_PREFIX = "<REDACTED_PYTHON_EXECUTABLE:"


def _interpreter_marker() -> str:
    # Distinguish virtual environments even if their executables share an inode.
    digest = hashlib.sha256(os.fsencode(sys.executable) + b"\0")
    with open(sys.executable, "rb") as binary:
        for block in iter(lambda: binary.read(65536), b""):
            digest.update(block)
    return _PREFIX + digest.hexdigest() + ">"


def signed_argv(argv: Sequence[str]) -> List[str]:
    result = []
    for pos, value in enumerate(argv):
        clean, kinds = scrub_sensitive_text(value)
        if pos == 0 and value == sys.executable and kinds == ["LOCAL_USER_PATH"]:
            result.append(_interpreter_marker())
        elif kinds or "<REDACTED_" in value:
            # Never replay a substitution or interpret a caller-provided marker.
            result.append("<REDACTED_ARGUMENT>")
        else:
            result.append(clean)
    return result


def replay_argv(signed: Sequence[str]) -> Optional[List[str]]:
    """Only resolve a signed marker after signature and workspace verification."""
    argv = list(signed)
    if argv[0].startswith(_PREFIX):
        if not sys.executable or argv[0] != _interpreter_marker():
            return None
        argv[0] = sys.executable
    if any("<REDACTED_" in arg for arg in argv) or argv[0] == "/workspace/project":
        return None
    return argv
