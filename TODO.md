# GDPR CLI RS TODO

## Core Scanner
- [x] Rust project bootstrap with CLI entrypoint
- [x] Static evidence extraction (HTML/CSS/JS/inline/meta)
- [x] Basic detectors (analytics, fonts, WordPress, third-party hosts)
- [x] Optional dynamic request collection via Playwright bridge
- [x] Native Rust Playwright integration (replace Node bridge)
- [x] Merge static + dynamic evidence with confidence scoring
- [x] Main parity: task-based sections (`general`, `ssl`, `fonts`, `prefetching`, `analytics`)
- [x] Main parity: selective scan flags (`--fonts`, `--ssl`, `--prefetching`, `--analytics`)

## Detection Coverage
- [x] Analytics host and code-signature detection
- [x] WordPress tracking hints (`pixel.wp.com`, `stats.wp.com`, `s.w.org`)
- [x] Expanded tracker catalog (Meta Pixel, TikTok, LinkedIn, Hotjar, etc.)
- [x] Cookie/CMP behavior analysis (before consent vs after consent)
- [x] Fingerprinting signal detection (canvas/webgl/audio APIs)
- [x] CDN and third-party classification rules from external JSON catalog
- [x] Main parity: detailed Google Analytics/GTM/Matomo feature extraction (IDs, anonymize_ip, force_ssl)
- [x] Main parity: WordPress theme/plugin extraction from asset paths

## CLI / UX
- [x] Human and JSON output modes
- [x] `--dynamic` mode for browser-backed request detection
- [x] `--input-file` mode for local fixture scans
- [x] Structured severity levels (info/warn/high)
- [x] Optional report export (`--out report.json`)
- [x] Main parity: tabular human output for font families/styles and DNS prefetch explanations
- [x] Main parity: full SSL certificate detail output (issuer, validity, fingerprints)
- [x] Main parity: global UI modes (`--verbose`, `--mute`) matching legacy behavior

## Testing
- [x] Unit tests for detector logic
- [x] Unit tests for URL normalization and URL resolution
- [x] Fixture-based integration test for detection pipeline
- [x] File-based integration test helper
- [x] CLI integration tests (`scan --output json`, `scan --input-file`)
- [x] Dynamic scan smoke test behind opt-in env var
- [ ] Regression fixtures copied from legacy known sites (master parity baseline)

## Performance / Reliability
- [x] Request timeouts and retry strategy tuning
- [x] Configurable limits for downloaded asset bodies
- [x] Local cache for previously seen assets
- [x] Parallel fetch pipeline for static assets

## Project Workflow
- [x] Local git repository initialized
- [x] Incremental local commits in small steps
- [x] Keep this TODO updated after every completed step
