# Changelog

All notable changes to `gdpr-cli-rs` are documented in this file.

## [0.1.0] - 2026-05-07

### Added
- Rust CLI scanner foundation with `scan` command and human/json output.
- Static analysis pipeline for HTML/CSS/JS assets, inline snippets, and metadata.
- Optional dynamic scan mode using native `playwright-rs`.
- Rule-based detections for analytics, fonts, WordPress, third-party hosts, CMP hints, and fingerprinting signals.
- External JSON host-rule catalog for tracker/CDN classification.
- Severity levels (`info`, `warn`, `high`) in findings and console output.
- JSON report export via `--out`.
- Local fixture scan support via `--input-file`.
- Runtime tuning via environment variables for timeouts, limits, retries, and cache path.
- Local static-asset cache and parallelized external asset fetches.
- Install-on-first-run behavior for dynamic Chromium browser binaries.

### Testing
- Unit tests for detectors and static parsing/url helpers.
- Integration tests for fixture detection pipeline.
- CLI integration tests (`--input-file`, `--output json`, `--out`).
- Opt-in dynamic smoke test gated by `GDPR_CLI_RUN_DYNAMIC_SMOKE`.

### Documentation
- Added `README.md` with usage examples, runtime configuration, and testing notes.
- Added and fully completed `TODO.md` roadmap.
