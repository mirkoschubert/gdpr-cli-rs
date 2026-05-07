# gdpr-cli-rs

Rust port of `gdpr-cli` for GDPR-focused website scans with:

- static analysis (HTML/CSS/JS + inline code),
- automatic browser-backed analysis for live URL scans,
- structured human-readable reports (powered by `comfy-table`),
- optional progress spinner for verbose runs (powered by `indicatif`),
- rule-based detection for trackers, fonts, WordPress, CDNs, consent hints, and fingerprinting signals.

## Modular check architecture

The scanner now uses a modular `collect -> evaluate -> report` pipeline:

- central pipeline orchestration in `src/pipeline.rs`
- typed check modules under `src/checks/*` (information, ssl, analytics, fonts, prefetching, wordpress, consent, tracking)
- shared report model in `src/report/model.rs`
- human and JSON output both rendered from the same typed model (no renderer-side parsing of free-text descriptions)

## Build

```bash
cargo build
```

## Run

Basic scan:

```bash
cargo run -- scan https://example.com
```

JSON output:

```bash
cargo run -- scan https://example.com --output json
```

The JSON report contains:

- `scan`: input/normalized/final URL metadata
- `page`: page metadata + SSL summary (if available)
- `summary`: findings aggregates
- `checks`: structured module payloads (`information`, `ssl`, `analytics`, `fonts`, `prefetching`, `wordpress`, `consent`, `tracking`)
- `findings`: normalized finding list

Scan local fixture HTML:

```bash
cargo run -- scan https://example.com --input-file ./fixtures/sample.html --output json
```

Write machine-readable report file:

```bash
cargo run -- scan https://example.com --output json --out ./report.json
```

Run baseline comparison across known websites:

```bash
cargo run -- baseline run --websites ./websites.txt --examples ./website-examples.md --out ./baseline-report.json
```

## CLI options

`scan [url]`

- `--input-file <path>`: scan local HTML instead of live URL fetch
- `--output <human|json>`: choose console output format
- `--out <path>`: additionally write findings as JSON report file
- `--verbose`: show progress spinner and stage updates
- `--mute`: print compact findings output

`baseline run`

- compares detections against expectations from `website-examples.md`
- writes structured JSON report for regression tracking

## Browser analysis requirements

Live URL scans automatically use native Rust Playwright bindings (`playwright-rs`) in addition to static analysis.

On first browser-backed run, the tool automatically tries to install missing Chromium browser binaries (install-on-first-run).

Example installation:

```bash
npx playwright@1.59.1 install chromium
```

If auto-install fails (offline/network restrictions), run the command above manually and retry.

## Runtime tuning via environment variables

Static fetch/runtime behavior can be tuned without recompiling:

- `GDPR_CLI_TIMEOUT_MS` (default: `8000`)
- `GDPR_CLI_MAX_ASSETS` (default: `25`)
- `GDPR_CLI_MAX_BODY_CHARS` (default: `20000`)
- `GDPR_CLI_RETRIES` (default: `1`)
- `GDPR_CLI_CACHE_DIR` (default: `.gdpr-cache`)
- `GDPR_CLI_RUN_DYNAMIC_SMOKE=1` to enable the opt-in dynamic smoke test

## Tests

Run full test suite:

```bash
cargo test
```

Includes:

- detector unit tests,
- parsing/url unit tests,
- fixture pipeline integration tests,
- CLI integration tests,
- opt-in dynamic smoke test.
