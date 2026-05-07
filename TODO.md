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
- [x] Centralized scan pipeline (`scan`, `baseline`, input-file flow)
- [x] Modular check architecture (`collect -> evaluate -> report`)

## Detection Coverage
- [x] Analytics host and code-signature detection
- [x] WordPress tracking hints (`pixel.wp.com`, `stats.wp.com`, `s.w.org`)
- [x] Expanded tracker catalog (Meta Pixel, TikTok, LinkedIn, Hotjar, etc.)
- [x] Cookie/CMP behavior analysis (before consent vs after consent)
- [x] Fingerprinting signal detection (canvas/webgl/audio APIs)
- [x] CDN and third-party classification rules from external JSON catalog
- [x] Main parity: detailed Google Analytics/GTM/Matomo feature extraction (IDs, anonymize_ip, force_ssl)
- [x] Main parity: WordPress theme/plugin extraction from asset paths
- [x] WordPress plugin risk map integration (typed data in checks + human report)
- [ ] Expand tracker and technology rule coverage from current seed sets

## CLI / UX
- [x] Human and JSON output modes
- [x] Automatic browser-backed analysis for live URL scans (no explicit `--dynamic` flag)
- [x] `--input-file` mode for local fixture scans
- [x] Structured severity levels (info/warn/high)
- [x] Optional report export (`--out report.json`)
- [x] Main parity: tabular human output for font families/styles and DNS prefetch explanations
- [x] Main parity: full SSL certificate detail output (issuer, validity, fingerprints)
- [x] Main parity: global UI modes (`--verbose`, `--mute`) matching legacy behavior
- [x] WordPress section: show mapped plugin risk details with color + wrapped descriptions

## Testing
- [x] Unit tests for detector logic
- [x] Unit tests for URL normalization and URL resolution
- [x] Fixture-based integration test for detection pipeline
- [x] File-based integration test helper
- [x] CLI integration tests (`scan --output json`, `scan --input-file`)
- [x] Dynamic scan smoke test behind opt-in env var
- [x] Baseline runner with `websites.txt` + `website-examples.md`
- [ ] Add module-level tests for each `src/checks/*` module
- [ ] Refresh/expand regression fixtures from legacy known sites

## Performance / Reliability
- [x] Request timeouts and retry strategy tuning
- [x] Configurable limits for downloaded asset bodies
- [x] Local cache for previously seen assets
- [x] Parallel fetch pipeline for static assets
- [ ] Optimize static/dynamic overlap (avoid redundant evidence collection where possible)

## Project Workflow
- [x] Local git repository initialized
- [x] Incremental local commits in small steps
- [x] Keep this TODO updated after every completed step

## Rules / Catalog
- [x] Replace runtime rules update path with in-repo rule maintenance
- [x] Introduce rule catalog API (`load_catalog`) for unified access
- [x] Split known host rules into trackers + technology catalogs
- [ ] Remove legacy `src/rules/known_hosts.json` after final verification
- [ ] Route section filtering by module IDs instead of category/tech-id heuristics
