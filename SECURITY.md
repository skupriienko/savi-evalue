# Security Policy

## Reporting a Vulnerability

Do not open public issues for security vulnerabilities.
Report vulnerabilities privately through GitHub Security Advisories for this repository.

## Security Guarantees

- Zero third-party Python runtime dependencies (`dependencies = []`).
- Pure Safe Rust (`#![forbid(unsafe_code)]`) worker with zero external crates.
- Fail-closed Unicode BiDi (`U+202A..U+202E`, `U+2066..U+2069`) and NUL byte rejection prior to JSON parsing.
- Constant-time SHA-256 digest comparison (`hmac.compare_digest` and byte-wise XOR accumulator) for pre-committed bet tapes and Stage-1 TOST contracts.
- Bounded 4 MiB (`4,194,304` bytes) payload guard across CLI, Rust worker, and Stdio MCP surfaces, plus `<= 8,000` character MCP wire cap.
- Strict `shell=False`, explicit timeout, and bounded pipe subprocess boundaries in `rust_bridge.py`.
