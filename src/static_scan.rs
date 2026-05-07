use anyhow::{Context, Result};
use reqwest::Client;
use scraper::{Html, Selector};
use std::env;
use std::time::Duration;
use tokio::time::timeout;
use url::Url;

use crate::model::Evidence;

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

#[derive(Debug, Clone)]
struct ScanRuntimeConfig {
    request_timeout_ms: u64,
    max_asset_fetches: usize,
    max_body_chars: usize,
    max_retries: usize,
}

impl Default for ScanRuntimeConfig {
    fn default() -> Self {
        Self {
            request_timeout_ms: 8_000,
            max_asset_fetches: 25,
            max_body_chars: 20_000,
            max_retries: 1,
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
        cfg
    }
}

async fn fetch_asset_body_with_retry(
    client: Client,
    asset_url: String,
    timeout_ms: u64,
    max_retries: usize,
) -> Option<String> {
    for _attempt in 0..=max_retries {
        let send_result = timeout(Duration::from_millis(timeout_ms), client.get(&asset_url).send()).await;
        let response = match send_result {
            Ok(Ok(resp)) => resp,
            _ => continue,
        };

        let body_result = timeout(Duration::from_millis(timeout_ms), response.text()).await;
        match body_result {
            Ok(Ok(body)) => return Some(body),
            _ => continue,
        }
    }
    None
}

pub async fn run_static_scan(input_url: &str) -> Result<Vec<Evidence>> {
    let runtime_cfg = ScanRuntimeConfig::from_env();
    let target = normalize_url(input_url)?;
    let client = Client::builder().build()?;
    let html_response = timeout(
        Duration::from_millis(runtime_cfg.request_timeout_ms),
        client.get(target.as_str()).send(),
    )
    .await
    .context("timed out while loading HTML")??;
    let html_body = timeout(
        Duration::from_millis(runtime_cfg.request_timeout_ms),
        html_response.text(),
    )
    .await
    .context("timed out while reading HTML body")?
    .context("could not read HTML body")?;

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
        handles.push(tokio::spawn(async move {
            let body = fetch_asset_body_with_retry(client, asset_url.clone(), timeout_ms, retries).await;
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

    Ok(evidence)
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
    }
}
