"""Tier-4 Deterministic SplitMix64 fuzzing, malformed JSON/float rejection, and >4 MiB cap tests."""

from __future__ import annotations

import io
import json
import subprocess
import sys

import pytest

from savi_evalue.contracts import MAX_STDIN_BYTES, canonical_json, sanitize_text_fail_closed
from savi_evalue.mcp_server import handle_request
from savi_evalue.rust_bridge import find_worker_binary
from savi_evalue.ville_savi import monitor_martingale


def _splitmix64(state: int) -> tuple[int, int]:
    state = (state + 0x9E3779B97F4A7C15) & 0xFFFFFFFFFFFFFFFF
    z = state
    z = ((z ^ (z >> 30)) * 0xBF58476D1CE4E5B9) & 0xFFFFFFFFFFFFFFFF
    z = ((z ^ (z >> 27)) * 0x94D049BB133111EB) & 0xFFFFFFFFFFFFFFFF
    return state, z ^ (z >> 31)


def test_fuzz_over_4mib_payload_rejected_across_python_and_rust() -> None:
    oversized = "a" * (MAX_STDIN_BYTES + 16)
    with pytest.raises(ValueError, match="PAYLOAD_TOO_LARGE"):
        sanitize_text_fail_closed(oversized, label="fuzz_payload")

    worker = find_worker_binary()
    assert worker is not None
    huge_json = ('{"cmd":"ping","pad":"' + ("x" * (MAX_STDIN_BYTES + 32)) + '"}').encode("utf-8")
    proc = subprocess.run(
        [str(worker)],
        input=huge_json,
        capture_output=True,
        timeout=10.0,
        check=False,
    )
    assert proc.returncode == 0
    resp = json.loads(proc.stdout.decode("utf-8"))
    assert resp["ok"] is False
    assert resp["error"] == "PAYLOAD_TOO_LARGE"


def test_fuzz_mcp_wire_truncation_stays_within_8000_chars(monkeypatch: pytest.MonkeyPatch) -> None:
    # Even on a large valid request or oversized line on stdio, responses stay bounded.
    steps = [{"e_value": "21/20"} for _ in range(150)]
    resp = handle_request(
        {
            "id": 1,
            "jsonrpc": "2.0",
            "method": "tools/call",
            "params": {
                "arguments": {"alpha": "1/20", "steps": steps},
                "name": "savi_evalue_step_martingale",
            },
        }
    )
    wire_text = resp["result"]["content"][0]["text"]
    assert len(wire_text) <= 8000

    # Test stdio > 4 MiB line guard via monkeypatched stdin/stdout buffers
    from savi_evalue import mcp_server

    big_line = b"x" * (MAX_STDIN_BYTES + 10) + b"\n"
    fake_in = type("FakeStdin", (), {"buffer": io.BytesIO(big_line)})()
    fake_out = io.StringIO()
    monkeypatch.setattr(sys, "stdin", fake_in)
    monkeypatch.setattr(sys, "stdout", fake_out)
    assert mcp_server.serve_stdio() == 0
    out_obj = json.loads(fake_out.getvalue().strip())
    assert out_obj["error"]["message"] == "TOO_LARGE"


def test_fuzz_rust_worker_malformed_and_ieee754_float_inputs() -> None:
    worker = find_worker_binary()
    assert worker is not None
    adversarial_inputs = [
        b"",
        b"{",
        b'{"cmd":"step_martingale","alpha":0.05}',
        b'{"cmd":"unknown_op"}',
        b'{"cmd":"ping","bad":"\x00"}',
        b"[" * 80 + b"]" * 80,
        b'{"cmd":"step_martingale","alpha":"1/0","steps":[]}',
    ]
    for raw in adversarial_inputs:
        proc = subprocess.run(
            [str(worker)],
            input=raw,
            capture_output=True,
            timeout=5.0,
            check=False,
        )
        assert proc.returncode == 0
        decoded = json.loads(proc.stdout.decode("utf-8"))
        assert decoded["ok"] is False


def test_fuzz_splitmix64_random_rational_streams_never_panic_and_match() -> None:
    state = 0xC0FFEE1234567890
    for _ in range(30):
        state, r_len = _splitmix64(state)
        length = int((r_len % 35) + 1)
        steps = []
        for _ in range(length):
            state, r1 = _splitmix64(state)
            state, r2 = _splitmix64(state)
            # Admissible bet in [-3/2, +3/2] on [0, 1] with mu_0 = 1/2
            b_num = int(r1 % 301) - 150  # [-150, +150] / 100 in [-1.5, +1.5]
            x_num = int(r2 % 101)  # [0, 100] / 100 in [0, 1]
            steps.append({"bet_fraction": f"{b_num}/100", "outcome": f"{x_num}/100"})
        res_r = monitor_martingale(steps, alpha="1/20", use_rust=True)
        res_p = monitor_martingale(steps, alpha="1/20", use_rust=False)
        assert canonical_json(res_r) == canonical_json(res_p)
