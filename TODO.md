# GDPR CLI RS TODO

## Core Scanner
- [x] Rust project bootstrap with CLI entrypoint
- [x] Static evidence extraction (HTML/CSS/JS/inline/meta)
- [x] Basic detectors (analytics, fonts, WordPress, third-party hosts)
- [x] Optional dynamic request collection via Playwright bridge
- [ ] Native Rust Playwright integration (replace Node bridge)
- [ ] Merge static + dynamic evidence with confidence scoring

## Detection Coverage
- [x] Analytics host and code-signature detection
- [x] WordPress tracking hints (`pixel.wp.com`, `stats.wp.com`, `s.w.org`)
- [x] Expanded tracker catalog (Meta Pixel, TikTok, LinkedIn, Hotjar, etc.)
- [ ] Cookie/CMP behavior analysis (before consent vs after consent)
- [ ] Fingerprinting signal detection (canvas/webgl/audio APIs)
- [x] CDN and third-party classification rules from external JSON catalog

## CLI / UX
- [x] Human and JSON output modes
- [x] `--dynamic` mode for browser-backed request detection
- [x] `--input-file` mode for local fixture scans
- [x] Structured severity levels (info/warn/high)
- [x] Optional report export (`--out report.json`)

## Testing
- [x] Unit tests for detector logic
- [x] Unit tests for URL normalization and URL resolution
- [x] Fixture-based integration test for detection pipeline
- [x] File-based integration test helper
- [x] CLI integration tests (`scan --output json`, `scan --input-file`)
- [x] Dynamic scan smoke test behind opt-in env var

## Performance / Reliability
- [x] Request timeouts and retry strategy tuning
- [x] Configurable limits for downloaded asset bodies
- [x] Local cache for previously seen assets
- [x] Parallel fetch pipeline for static assets

## Project Workflow
- [x] Local git repository initialized
- [x] Incremental local commits in small steps
- [x] Keep this TODO updated after every completed step
