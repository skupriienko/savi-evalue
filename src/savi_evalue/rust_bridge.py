"""Subprocess boundary for the Pure Safe Rust savi-evalue-worker binary."""

from __future__ import annotations

import json
import shutil
import subprocess  # nosec B404
from pathlib import Path
from typing import Any

from savi_evalue.contracts import (
    MAX_STDIN_BYTES,
    HomonymTypeError,
    canonical_json,
)

WORKER_NAME = "savi-evalue-worker"


def find_worker_binary() -> Path | None:
    """Locate the compiled savi-evalue-worker binary if available."""
    pkg_dir = Path(__file__).resolve().parent
    candidates = [
        pkg_dir / "_bin" / WORKER_NAME,
        pkg_dir.parent.parent / "rust" / "target" / "release" / WORKER_NAME,
        pkg_dir.parent.parent / "rust" / "target" / "debug" / WORKER_NAME,
    ]
    for path in candidates:
        if path.is_file():
            return path
    which = shutil.which(WORKER_NAME)
    return Path(which) if which else None


def call_rust_worker(
    payload: dict[str, Any],
    *,
    timeout: float = 15.0,
) -> dict[str, Any] | None:
    """Invoke the Pure Safe Rust worker over stdio with shell=False and 4 MiB guard."""
    worker = find_worker_binary()
    if worker is None:
        return None
    raw = canonical_json(payload).encode("utf-8")
    if len(raw) > MAX_STDIN_BYTES:
        raise ValueError(f"PAYLOAD_TOO_LARGE: {len(raw)} > {MAX_STDIN_BYTES}")
    proc = subprocess.run(
        [str(worker)],
        input=raw,
        capture_output=True,
        timeout=timeout,
        check=False,
    )  # nosec B603
    if proc.returncode != 0 or not proc.stdout:
        return None
    decoded = json.loads(proc.stdout.decode("utf-8"))
    if not isinstance(decoded, dict):
        return None
    if not decoded.get("ok"):
        err = str(decoded.get("error", "RUST_WORKER_ERROR"))
        if "HOMONYM_TYPE_ERROR" in err:
            raise HomonymTypeError(err)
        raise ValueError(err)
    return decoded
