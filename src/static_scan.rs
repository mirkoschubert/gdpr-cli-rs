use anyhow::{Context, Result};
use reqwest::Client;
use scraper::{Html, Selector};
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

pub async fn run_static_scan(input_url: &str) -> Result<Vec<Evidence>> {
    let target = normalize_url(input_url)?;
    let client = Client::builder().build()?;
    let html_body = client
        .get(target.as_str())
        .send()
        .await?
        .text()
        .await
        .context("could not read HTML body")?;

    let document = Html::parse_document(&html_body);
    let script_sel = Selector::parse("script[src]").expect("valid selector");
    let css_sel = Selector::parse("link[rel='stylesheet'][href]").expect("valid selector");
    let img_sel = Selector::parse("img[src]").expect("valid selector");
    let meta_sel = Selector::parse("meta[name='generator'][content]").expect("valid selector");

    let mut evidence = Vec::new();

    let mut external_assets = Vec::new();

    for el in document.select(&script_sel) {
        if let Some(src) = el.value().attr("src").and_then(|v| resolve_url(&target, v)) {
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
            .and_then(|v| resolve_url(&target, v))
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
        if let Some(src) = el.value().attr("src").and_then(|v| resolve_url(&target, v)) {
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

    let inline_script_sel = Selector::parse("script:not([src])").expect("valid selector");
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

    let inline_style_sel = Selector::parse("style").expect("valid selector");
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

    for (asset_url, asset_kind) in external_assets.into_iter().take(25) {
        if asset_kind != "script" && asset_kind != "stylesheet" {
            continue;
        }
        if let Ok(response) = client.get(&asset_url).send().await {
            if let Ok(body) = response.text().await {
                let trimmed = body.trim();
                if !trimmed.is_empty() {
                    evidence.push(Evidence {
                        url: asset_url,
                        kind: format!("{asset_kind}_body"),
                        content: Some(trimmed.chars().take(20_000).collect()),
                    });
                }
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
}
