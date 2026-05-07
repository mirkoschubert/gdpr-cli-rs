use anyhow::Result;
use playwright_rs::{install_browsers, Playwright};
use scraper::{Html, Selector};
use url::Url;

use crate::model::Evidence;

fn resolve_url(base: &Url, maybe_relative: &str) -> Option<String> {
    if maybe_relative.trim().is_empty() {
        return None;
    }
    if let Ok(url) = Url::parse(maybe_relative) {
        return Some(url.to_string());
    }
    base.join(maybe_relative).ok().map(|u| u.to_string())
}

fn collect_dynamic_dom_evidence(target: &Url, html: &str) -> Vec<Evidence> {
    let document = Html::parse_document(html);
    let script_sel = Selector::parse("script[src]").expect("valid selector");
    let css_sel = Selector::parse("link[rel='stylesheet'][href]").expect("valid selector");
    let img_sel = Selector::parse("img[src]").expect("valid selector");
    let mut evidence = Vec::new();

    for el in document.select(&script_sel) {
        if let Some(src) = el.value().attr("src").and_then(|v| resolve_url(target, v)) {
            evidence.push(Evidence {
                url: src,
                kind: "dynamic_script".to_string(),
                content: None,
            });
        }
    }
    for el in document.select(&css_sel) {
        if let Some(href) = el.value().attr("href").and_then(|v| resolve_url(target, v)) {
            evidence.push(Evidence {
                url: href,
                kind: "dynamic_stylesheet".to_string(),
                content: None,
            });
        }
    }
    for el in document.select(&img_sel) {
        if let Some(src) = el.value().attr("src").and_then(|v| resolve_url(target, v)) {
            evidence.push(Evidence {
                url: src,
                kind: "dynamic_image".to_string(),
                content: None,
            });
        }
    }

    evidence
}

pub async fn run_dynamic_scan(url: &str) -> Result<Vec<Evidence>> {
    let normalized = if url.starts_with("http://") || url.starts_with("https://") {
        url.to_string()
    } else {
        format!("https://{url}")
    };
    let target = Url::parse(&normalized)?;
    let playwright = Playwright::launch().await?;
    let browser = match playwright.chromium().launch().await {
        Ok(browser) => browser,
        Err(first_err) => {
            // Install-on-first-run fallback: if browsers are missing or outdated,
            // install Chromium once and retry launch.
            eprintln!(
                "[dynamic] Chromium launch failed, starting one-time browser install..."
            );
            install_browsers(Some(&["chromium"])).await.map_err(|install_err| {
                anyhow::anyhow!(
                    "failed to launch chromium ({first_err}); automatic browser install also failed ({install_err})"
                )
            })?;
            eprintln!("[dynamic] Browser install finished, retrying launch...");
            playwright.chromium().launch().await.map_err(|retry_err| {
                anyhow::anyhow!(
                    "failed to launch chromium after automatic install attempt: {retry_err}"
                )
            })?
        }
    };
    let page = browser.new_page().await?;

    let _ = page.goto(&normalized, None).await?;
    tokio::time::sleep(std::time::Duration::from_millis(1500)).await;

    let rendered_html = page.content().await.unwrap_or_default();
    browser.close().await?;

    let mut evidence = vec![Evidence {
        url: target.to_string(),
        kind: "dynamic_document".to_string(),
        content: None,
    }];
    evidence.extend(collect_dynamic_dom_evidence(&target, &rendered_html));

    Ok(evidence)
}
