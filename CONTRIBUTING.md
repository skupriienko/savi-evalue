# Contributing

Thank you for contributing to `savi-evalue`.

## Development Setup

```bash
pip install -e ".[dev]"
cargo build --release --manifest-path rust/Cargo.toml
cp rust/target/release/savi-evalue-worker src/savi_evalue/_bin/savi-evalue-worker
chmod +x src/savi_evalue/_bin/savi-evalue-worker
cargo test --manifest-path rust/Cargo.toml
pytest -W error -q
```

## Standards

- Keep `[project].dependencies` empty (`dependencies = []`).
- Enforce `#![forbid(unsafe_code)]` and zero external crates in `rust/Cargo.toml`.
- Preserve 100% 1:1 canonical JSON and SHA-256 receipt parity between the Rust worker and `--no-rust` Python fallback.
- Use exact rational and integer floor arithmetic only; never introduce IEEE-754 floating-point drift into verdicts.
- Pass `ruff check src tests`, `mypy --strict src`, `cargo clippy --all-targets -- -D warnings`, and all 5 test tiers.
