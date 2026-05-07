use anyhow::{Context, Result};
use openssl::hash::MessageDigest;
use openssl::nid::Nid;
use openssl::ssl::{SslConnector, SslMethod};
use reqwest::Client;
use scraper::{Html, Selector};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio::time::timeout;
use url::Url;

use crate::model::Evidence;
use serde::Serialize;

pub fn normalize_scan_url(input: &str) -> Result<String> {
    Ok(normalize_url(input)?.to_string())
}

fn normalize_url(input: &str) -> Result<Url> {
    if input.starts_with("http://") || input.starts_with("https://") {
        Url::parse(input).context("invalid URL")
    } else {
        Url::parse(&format!("https://{input}")).context("invalid URL")
    }
}

fn resolve_url(base: &Url, maybe_relative: &str) -> Option<String> {
    if maybe_relative.trim().is_empty() {
        return None;
    }
    if let Ok(url) = Url::parse(maybe_relative) {
        return Some(url.to_string());
    }
    base.join(maybe_relative).ok().map(|u| u.to_string())
}

pub(crate) fn collect_document_evidence(
    target: &Url,
    html_body: &str,
) -> (Vec<Evidence>, Vec<(String, String)>) {
    let document = Html::parse_document(html_body);
    let script_sel = Selector::parse("script[src]").expect("valid selector");
    let css_sel = Selector::parse("link[rel='stylesheet'][href]").expect("valid selector");
    let dns_prefetch_sel =
        Selector::parse("link[rel='dns-prefetch'][href]").expect("valid selector");
    let preconnect_sel =
        Selector::parse("link[rel='preconnect'][href]").expect("valid selector");
    let prefetch_sel = Selector::parse("link[rel='prefetch'][href]").expect("valid selector");
    let img_sel = Selector::parse("img[src]").expect("valid selector");
    let meta_sel = Selector::parse("meta[name='generator'][content]").expect("valid selector");
    let inline_script_sel = Selector::parse("script:not([src])").expect("valid selector");
    let inline_style_sel = Selector::parse("style").expect("valid selector");

    let mut evidence = Vec::new();
    let mut external_assets = Vec::new();

    for el in document.select(&script_sel) {
        if let Some(src) = el.value().attr("src").and_then(|v| resolve_url(target, v)) {
            external_assets.push((src.clone(), "script".to_string()));
            evidence.push(Evidence {
                url: src,
                kind: "script".to_string(),
                content: None,
            });
        }
    }

    for el in document.select(&css_sel) {
        if let Some(href) = el
            .value()
            .attr("href")
            .and_then(|v| resolve_url(target, v))
        {
            external_assets.push((href.clone(), "stylesheet".to_string()));
            evidence.push(Evidence {
                url: href,
                kind: "stylesheet".to_string(),
                content: None,
            });
        }
    }

    for el in document.select(&dns_prefetch_sel) {
        if let Some(href) = el.value().attr("href").and_then(|v| resolve_url(target, v)) {
            evidence.push(Evidence {
                url: href,
                kind: "dns_prefetch".to_string(),
                content: None,
            });
        }
    }

    for el in document.select(&preconnect_sel) {
        if let Some(href) = el.value().attr("href").and_then(|v| resolve_url(target, v)) {
            evidence.push(Evidence {
                url: href,
                kind: "preconnect".to_string(),
                content: None,
            });
        }
    }

    for el in document.select(&prefetch_sel) {
        if let Some(href) = el.value().attr("href").and_then(|v| resolve_url(target, v)) {
            evidence.push(Evidence {
                url: href,
                kind: "prefetch".to_string(),
                content: None,
            });
        }
    }

    for el in document.select(&img_sel) {
        if let Some(src) = el.value().attr("src").and_then(|v| resolve_url(target, v)) {
            evidence.push(Evidence {
                url: src,
                kind: "image".to_string(),
                content: None,
            });
        }
    }

    for el in document.select(&meta_sel) {
        if let Some(content) = el.value().attr("content") {
            evidence.push(Evidence {
                url: format!("generator:{content}"),
                kind: "meta".to_string(),
                content: None,
            });
        }
    }

    for (idx, el) in document.select(&inline_script_sel).enumerate() {
        let code = el.text().collect::<Vec<_>>().join("\n").trim().to_string();
        if !code.is_empty() {
            evidence.push(Evidence {
                url: format!("inline:script:{idx}"),
                kind: "inline_script".to_string(),
                content: Some(code),
            });
        }
    }

    for (idx, el) in document.select(&inline_style_sel).enumerate() {
        let css = el.text().collect::<Vec<_>>().join("\n").trim().to_string();
        if !css.is_empty() {
            evidence.push(Evidence {
                url: format!("inline:style:{idx}"),
                kind: "inline_style".to_string(),
                content: Some(css),
            });
        }
    }

    (evidence, external_assets)
}

pub fn collect_document_evidence_for_test(base_url: &str, html_body: &str) -> Vec<Evidence> {
    let base = normalize_url(base_url).expect("base URL should be valid");
    collect_document_evidence(&base, html_body).0
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct ScanSummary {
    pub final_url: String,
    pub title: Option<String>,
    pub description: Option<String>,
    pub generators: Vec<String>,
    pub https_enabled: bool,
    pub ssl: Option<SslSummary>,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct SslSummary {
    pub common_name: Option<String>,
    pub issuer_country: Option<String>,
    pub issuer_org: Option<String>,
    pub issuer_cn: Option<String>,
    pub valid_from: Option<String>,
    pub valid_to: Option<String>,
    pub serial_number: Option<String>,
    pub fingerprint_sha1: Option<String>,
    pub fingerprint_sha256: Option<String>,
}

#[derive(Debug, Clone)]
struct ScanRuntimeConfig {
    request_timeout_ms: u64,
    max_asset_fetches: usize,
    max_body_chars: usize,
    max_retries: usize,
    cache_dir: String,
}

impl Default for ScanRuntimeConfig {
    fn default() -> Self {
        Self {
            request_timeout_ms: 8_000,
            max_asset_fetches: 25,
            max_body_chars: 20_000,
            max_retries: 1,
            cache_dir: ".gdpr-cache".to_string(),
        }
    }
}

impl ScanRuntimeConfig {
    fn from_env() -> Self {
        let mut cfg = Self::default();
        if let Ok(v) = env::var("GDPR_CLI_TIMEOUT_MS").and_then(|v| {
            v.parse::<u64>()
                .map_err(|_| env::VarError::NotPresent)
        }) {
            cfg.request_timeout_ms = v;
        }
        if let Ok(v) = env::var("GDPR_CLI_MAX_ASSETS").and_then(|v| {
            v.parse::<usize>()
                .map_err(|_| env::VarError::NotPresent)
        }) {
            cfg.max_asset_fetches = v;
        }
        if let Ok(v) = env::var("GDPR_CLI_MAX_BODY_CHARS").and_then(|v| {
            v.parse::<usize>()
                .map_err(|_| env::VarError::NotPresent)
        }) {
            cfg.max_body_chars = v;
        }
        if let Ok(v) = env::var("GDPR_CLI_RETRIES").and_then(|v| {
            v.parse::<usize>()
                .map_err(|_| env::VarError::NotPresent)
        }) {
            cfg.max_retries = v;
        }
        if let Ok(v) = env::var("GDPR_CLI_CACHE_DIR") {
            if !v.trim().is_empty() {
                cfg.cache_dir = v;
            }
        }
        cfg
    }
}

fn cache_file_for_url(cache_dir: &Path, asset_url: &str) -> PathBuf {
    let mut key = asset_url
        .chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() {
                ch
            } else {
                '_'
            }
        })
        .collect::<String>();
    if key.len() > 180 {
        key.truncate(180);
    }
    key.push_str(&format!("_{}.cache", asset_url.len()));
    cache_dir.join(key)
}

fn read_from_cache(cache_dir: &Path, asset_url: &str) -> Option<String> {
    let path = cache_file_for_url(cache_dir, asset_url);
    fs::read_to_string(path).ok()
}

fn write_to_cache(cache_dir: &Path, asset_url: &str, body: &str) {
    if fs::create_dir_all(cache_dir).is_err() {
        return;
    }
    let path = cache_file_for_url(cache_dir, asset_url);
    let _ = fs::write(path, body);
}

async fn fetch_asset_body_with_retry(
    client: Client,
    asset_url: String,
    timeout_ms: u64,
    max_retries: usize,
    cache_dir: PathBuf,
) -> Option<String> {
    if let Some(cached) = read_from_cache(&cache_dir, &asset_url) {
        return Some(cached);
    }

    for _attempt in 0..=max_retries {
        let send_result = timeout(Duration::from_millis(timeout_ms), client.get(&asset_url).send()).await;
        let response = match send_result {
            Ok(Ok(resp)) => resp,
            _ => continue,
        };

        let body_result = timeout(Duration::from_millis(timeout_ms), response.text()).await;
        match body_result {
            Ok(Ok(body)) => {
                write_to_cache(&cache_dir, &asset_url, &body);
                return Some(body);
            }
            _ => continue,
        }
    }
    None
}

fn first_entry_by_nid(name: &openssl::x509::X509NameRef, nid: Nid) -> Option<String> {
    name.entries_by_nid(nid)
        .next()
        .and_then(|e| e.data().as_utf8().ok().map(|s| s.to_string()))
}

fn fetch_ssl_summary_blocking(host: &str, port: u16) -> Option<SslSummary> {
    let connector = SslConnector::builder(SslMethod::tls()).ok()?.build();
    let tcp = std::net::TcpStream::connect((host, port)).ok()?;
    tcp.set_read_timeout(Some(Duration::from_secs(8))).ok()?;
    tcp.set_write_timeout(Some(Duration::from_secs(8))).ok()?;
    let ssl = connector.connect(host, tcp).ok()?;
    let cert = ssl.ssl().peer_certificate()?;

    let subject = cert.subject_name();
    let issuer = cert.issuer_name();
    let serial = cert.serial_number().to_bn().ok()?.to_hex_str().ok()?.to_string();
    let fp_sha1 = cert
        .digest(MessageDigest::sha1())
        .ok()
        .map(|b| b.iter().map(|x| format!("{x:02X}")).collect::<Vec<_>>().join(":"));
    let fp_sha256 = cert
        .digest(MessageDigest::sha256())
        .ok()
        .map(|b| b.iter().map(|x| format!("{x:02X}")).collect::<Vec<_>>().join(":"));

    Some(SslSummary {
        common_name: first_entry_by_nid(subject, Nid::COMMONNAME),
        issuer_country: first_entry_by_nid(issuer, Nid::COUNTRYNAME),
        issuer_org: first_entry_by_nid(issuer, Nid::ORGANIZATIONNAME),
        issuer_cn: first_entry_by_nid(issuer, Nid::COMMONNAME),
        valid_from: Some(cert.not_before().to_string()),
        valid_to: Some(cert.not_after().to_string()),
        serial_number: Some(serial),
        fingerprint_sha1: fp_sha1,
        fingerprint_sha256: fp_sha256,
    })
}

pub async fn run_static_scan(input_url: &str) -> Result<(Vec<Evidence>, ScanSummary)> {
    let runtime_cfg = ScanRuntimeConfig::from_env();
    let cache_dir = PathBuf::from(runtime_cfg.cache_dir.clone());
    let target = normalize_url(input_url)?;
    let client = Client::builder().build()?;
    let html_response = timeout(
        Duration::from_millis(runtime_cfg.request_timeout_ms),
        client.get(target.as_str()).send(),
    )
    .await
    .context("timed out while loading HTML")??;
    let final_url = html_response.url().to_string();
    let html_body = timeout(
        Duration::from_millis(runtime_cfg.request_timeout_ms),
        html_response.text(),
    )
    .await
    .context("timed out while reading HTML body")?
    .context("could not read HTML body")?;

    let document = Html::parse_document(&html_body);
    let title_sel = Selector::parse("title").expect("valid selector");
    let description_sel = Selector::parse("meta[name='description'][content]").expect("valid selector");
    let generator_sel = Selector::parse("meta[name='generator'][content]").expect("valid selector");

    let title = document
        .select(&title_sel)
        .next()
        .map(|el| el.text().collect::<Vec<_>>().join(" ").trim().to_string())
        .filter(|s| !s.is_empty());
    let description = document
        .select(&description_sel)
        .next()
        .and_then(|el| el.value().attr("content"))
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let generators = document
        .select(&generator_sel)
        .filter_map(|el| el.value().attr("content").map(|s| s.trim().to_string()))
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>();

    let (mut evidence, external_assets) = collect_document_evidence(&target, &html_body);

    let mut handles = Vec::new();
    for (asset_url, asset_kind) in external_assets
        .into_iter()
        .filter(|(_, kind)| kind == "script" || kind == "stylesheet")
        .take(runtime_cfg.max_asset_fetches)
    {
        let client = client.clone();
        let timeout_ms = runtime_cfg.request_timeout_ms;
        let retries = runtime_cfg.max_retries;
        let cache_dir = cache_dir.clone();
        handles.push(tokio::spawn(async move {
            let body = fetch_asset_body_with_retry(
                client,
                asset_url.clone(),
                timeout_ms,
                retries,
                cache_dir,
            )
            .await;
            (asset_url, asset_kind, body)
        }));
    }

    for handle in handles {
        if let Ok((asset_url, asset_kind, Some(body))) = handle.await {
            let trimmed = body.trim();
            if !trimmed.is_empty() {
                evidence.push(Evidence {
                    url: asset_url,
                    kind: format!("{asset_kind}_body"),
                    content: Some(trimmed.chars().take(runtime_cfg.max_body_chars).collect()),
                });
            }
        }
    }

    let summary = ScanSummary {
        final_url,
        title,
        description,
        generators,
        https_enabled: target.scheme() == "https",
        ssl: None,
    };
    if target.scheme() == "https" {
        if let Some(host) = target.host_str().map(|h| h.to_string()) {
            let ssl = tokio::task::spawn_blocking(move || fetch_ssl_summary_blocking(&host, 443))
                .await
                .ok()
                .flatten();
            let mut with_ssl = summary;
            with_ssl.ssl = ssl;
            return Ok((evidence, with_ssl));
        }
    }

    Ok((evidence, summary))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_url_adds_https_when_missing() {
        let url = normalize_url("example.com").expect("URL should normalize");
        assert_eq!(url.as_str(), "https://example.com/");
    }

    #[test]
    fn normalize_scan_url_returns_https_string_when_missing_scheme() {
        let normalized = normalize_scan_url("spiegel.de").expect("URL should normalize");
        assert_eq!(normalized, "https://spiegel.de/");
    }

    #[test]
    fn resolve_url_handles_relative_and_absolute() {
        let base = Url::parse("https://example.com/path/").expect("base URL");
        let rel = resolve_url(&base, "../script.js").expect("relative URL should resolve");
        let abs = resolve_url(&base, "https://cdn.example.org/lib.js").expect("absolute URL");

        assert_eq!(rel, "https://example.com/script.js");
        assert_eq!(abs, "https://cdn.example.org/lib.js");
    }

    #[test]
    fn collect_document_evidence_extracts_expected_kinds() {
        let base = Url::parse("https://example.com/").expect("base URL");
        let html = r#"
            <html>
              <head>
                <meta name="generator" content="WordPress 6.0" />
                <link rel="stylesheet" href="/style.css" />
                <link rel="dns-prefetch" href="//fonts.googleapis.com" />
                <link rel="preconnect" href="https://fonts.gstatic.com" />
                <link rel="prefetch" href="/next-chunk.js" />
                <style>body { color: black; }</style>
              </head>
              <body>
                <script src="/app.js"></script>
                <script>gtag('config', 'UA-1-1')</script>
                <img src="https://cdn.example.org/logo.png" />
              </body>
            </html>
        "#;

        let (evidence, assets) = collect_document_evidence(&base, html);
        let kinds: Vec<&str> = evidence.iter().map(|e| e.kind.as_str()).collect();

        assert!(kinds.contains(&"meta"));
        assert!(kinds.contains(&"stylesheet"));
        assert!(kinds.contains(&"dns_prefetch"));
        assert!(kinds.contains(&"preconnect"));
        assert!(kinds.contains(&"prefetch"));
        assert!(kinds.contains(&"inline_style"));
        assert!(kinds.contains(&"script"));
        assert!(kinds.contains(&"inline_script"));
        assert!(kinds.contains(&"image"));
        assert_eq!(assets.len(), 2);
    }

    #[test]
    fn runtime_config_has_sane_defaults() {
        let cfg = ScanRuntimeConfig::default();
        assert_eq!(cfg.request_timeout_ms, 8_000);
        assert_eq!(cfg.max_asset_fetches, 25);
        assert_eq!(cfg.max_body_chars, 20_000);
        assert_eq!(cfg.max_retries, 1);
        assert_eq!(cfg.cache_dir, ".gdpr-cache");
    }

    #[test]
    fn cache_file_name_is_stable_and_sanitized() {
        let dir = Path::new("/tmp/cache");
        let path = cache_file_for_url(dir, "https://example.com/a.js?x=1");
        let as_text = path.to_string_lossy();
        assert!(as_text.contains("https___example_com_a_js_x_1_28.cache"));
    }
}
