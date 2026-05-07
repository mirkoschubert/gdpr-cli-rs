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
- [ ] Expanded tracker catalog (Meta Pixel, TikTok, LinkedIn, Hotjar, etc.)
- [ ] Cookie/CMP behavior analysis (before consent vs after consent)
- [ ] Fingerprinting signal detection (canvas/webgl/audio APIs)
- [ ] CDN and third-party classification rules from external JSON catalog

## CLI / UX
- [x] Human and JSON output modes
- [x] `--dynamic` mode for browser-backed request detection
- [x] `--input-file` mode for local fixture scans
- [ ] Structured severity levels (info/warn/high)
- [ ] Optional report export (`--out report.json`)

## Testing
- [x] Unit tests for detector logic
- [x] Unit tests for URL normalization and URL resolution
- [x] Fixture-based integration test for detection pipeline
- [x] File-based integration test helper
- [ ] CLI integration tests (`scan --output json`, `scan --input-file`)
- [ ] Dynamic scan smoke test behind opt-in env var

## Performance / Reliability
- [ ] Request timeouts and retry strategy tuning
- [ ] Configurable limits for downloaded asset bodies
- [ ] Local cache for previously seen assets
- [ ] Parallel fetch pipeline for static assets

## Project Workflow
- [x] Local git repository initialized
- [x] Incremental local commits in small steps
- [ ] Keep this TODO updated after every completed step
