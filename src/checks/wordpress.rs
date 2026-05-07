use super::types::{CheckInput, WordpressCheck, WordpressPluginRiskMatch};
use crate::rule_catalog::{load_catalog, WordpressRiskPlugin};
use regex::Regex;
use std::collections::{BTreeSet, HashMap};

fn plugin_slug_from_url(url: &str) -> Option<String> {
    let re = Regex::new(r"/wp-content/plugins/([^/]+)/").expect("valid wordpress plugin regex");
    re.captures(url)
        .and_then(|cap| cap.get(1))
        .map(|m| m.as_str().to_string())
}

fn theme_slug_from_url(url: &str) -> Option<String> {
    let re = Regex::new(r"/wp-content/themes/([^/]+)/").expect("valid wordpress theme regex");
    re.captures(url)
        .and_then(|cap| cap.get(1))
        .map(|m| m.as_str().to_string())
}

fn is_wordpress(input: &CheckInput<'_>, plugin_slugs: &BTreeSet<String>, theme_slugs: &BTreeSet<String>) -> bool {
    if !plugin_slugs.is_empty() || !theme_slugs.is_empty() {
        return true;
    }
    if let Some(summary) = input.page_summary
        && summary
            .generators
            .iter()
            .any(|g| g.to_ascii_lowercase().contains("wordpress"))
    {
        return true;
    }
    input.findings.iter().any(|f| f.tech_id.starts_with("wordpress"))
}

fn to_match(plugin: &WordpressRiskPlugin) -> WordpressPluginRiskMatch {
    WordpressPluginRiskMatch {
        slug: plugin.slug.clone(),
        name: plugin.name.clone(),
        description: plugin.description.clone(),
        gdpr_status: plugin.gdpr_status.clone(),
        category: plugin.category.clone(),
        version_tested: plugin.version_tested.clone(),
        cookies: plugin.cookies.clone(),
        risk_score: plugin.risk_score,
        severity: plugin.severity.clone(),
        risk_tags: plugin.risk_tags.clone(),
    }
}

pub fn evaluate(input: &CheckInput<'_>) -> WordpressCheck {
    let mut plugin_slugs = BTreeSet::new();
    let mut theme_slugs = BTreeSet::new();
    let mut matched_urls = BTreeSet::new();

    for ev in input.evidence {
        if let Some(slug) = plugin_slug_from_url(&ev.url) {
            plugin_slugs.insert(slug);
            matched_urls.insert(ev.url.clone());
        }
        if let Some(slug) = theme_slug_from_url(&ev.url) {
            theme_slugs.insert(slug);
            matched_urls.insert(ev.url.clone());
        }
    }

    let wordpress_detected = is_wordpress(input, &plugin_slugs, &theme_slugs);
    let by_slug: HashMap<String, WordpressRiskPlugin> = load_catalog()
        .wordpress_risk
        .plugins
        .into_iter()
        .map(|p| (p.slug.clone(), p))
        .collect();

    let mut matched_plugins = Vec::new();
    let mut unmapped = Vec::new();
    let mut statuses = BTreeSet::new();
    let mut categories = BTreeSet::new();
    let mut cookies = BTreeSet::new();
    let mut risk_tags = BTreeSet::new();
    let mut score_total = 0u32;

    for slug in &plugin_slugs {
        if let Some(plugin) = by_slug.get(slug) {
            let item = to_match(plugin);
            if let Some(status) = &item.gdpr_status {
                statuses.insert(status.clone());
            }
            if let Some(category) = &item.category {
                categories.insert(category.clone());
            }
            if let Some(cookie) = &item.cookies {
                cookies.insert(cookie.clone());
            }
            for tag in &item.risk_tags {
                risk_tags.insert(tag.clone());
            }
            score_total += item.risk_score;
            matched_plugins.push(item);
        } else {
            unmapped.push(slug.clone());
        }
    }

    matched_plugins.sort_by(|a, b| a.slug.cmp(&b.slug));
    unmapped.sort();

    WordpressCheck {
        wordpress_detected,
        plugin_slugs: plugin_slugs.into_iter().collect(),
        theme_slugs: theme_slugs.into_iter().collect(),
        matched_urls: matched_urls.into_iter().collect(),
        matched_plugins: matched_plugins.clone(),
        unmapped_plugin_slugs: unmapped,
        gdpr_statuses: statuses.into_iter().collect(),
        categories: categories.into_iter().collect(),
        cookies: cookies.into_iter().collect(),
        risk_tags: risk_tags.into_iter().collect(),
        avg_risk_score: if matched_plugins.is_empty() {
            None
        } else {
            Some(score_total / (matched_plugins.len() as u32))
        },
    }
}
