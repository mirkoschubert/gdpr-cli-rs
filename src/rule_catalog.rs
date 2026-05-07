use directories::ProjectDirs;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::env;
use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};
use crate::model::{Evidence, Finding};
use url::Url;

#[derive(Debug, Clone, Deserialize)]
pub struct HostRule {
    pub host: String,
    pub tech_id: String,
    pub category: String,
    pub severity: String,
    pub title: String,
    pub description: String,
}

pub fn known_host_rules() -> Vec<HostRule> {
    serde_json::from_str(include_str!("rules/known_hosts.json"))
        .expect("known_hosts.json must be valid")
}

#[derive(Debug, Clone, Deserialize)]
pub struct WeightedRule {
    pub id: String,
    pub category: String,
    pub severity: String,
    pub title: String,
    pub description: String,
    pub threshold: f64,
    #[serde(default)]
    pub indicators: Vec<Indicator>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Indicator {
    pub kind: String,
    pub pattern: String,
    pub weight: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RulesSourcesConfig {
    pub sources: Vec<SourceConfig>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SourceConfig {
    pub id: String,
    pub enabled: bool,
    pub url: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct CachedTrackersCatalog {
    schema: String,
    source: String,
    source_url: String,
    attribution: String,
    license: String,
    generated_at: String,
    services: Vec<CachedTrackerService>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct CachedTrackerService {
    service_id: String,
    category_guess: String,
    domains: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct CachedWordpressRiskCatalog {
    schema: String,
    source: String,
    source_url: String,
    classification: String,
    generated_at: String,
    plugins: Vec<CachedWordpressRiskPlugin>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct CachedWordpressRiskPlugin {
    slug: String,
    risk_tags: Vec<String>,
    severity: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct WordpressRiskCatalog {
    #[serde(default)]
    pub schema: String,
    #[serde(default)]
    pub source: String,
    #[serde(default)]
    pub source_url: String,
    #[serde(default)]
    pub generated_at: String,
    #[serde(default)]
    pub note: String,
    pub plugins: Vec<WordpressRiskPlugin>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct WordpressRiskPlugin {
    pub slug: String,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub gdpr_status: Option<String>,
    #[serde(default)]
    pub category: Option<String>,
    #[serde(default)]
    pub version_tested: Option<String>,
    #[serde(default)]
    pub cookies: Option<String>,
    #[serde(default)]
    pub risk_score: u32,
    pub risk_tags: Vec<String>,
    pub severity: String,
}

pub fn weighted_rules() -> Vec<WeightedRule> {
    let mut rules: Vec<WeightedRule> = Vec::new();
    for body in [
        include_str!("rules/trackers/core.json"),
        include_str!("rules/technology/core.json"),
    ] {
        if let Ok(mut part) = serde_json::from_str::<Vec<WeightedRule>>(body) {
            rules.append(&mut part);
        }
    }
    rules
}

pub fn wordpress_risk_catalog() -> WordpressRiskCatalog {
    serde_json::from_str(include_str!("rules/wordpress/plugin_risk_map.json"))
        .expect("wordpress/plugin_risk_map.json must be valid")
}

pub fn evaluate_weighted_rule(rule: &WeightedRule, urls: &[String], code_blob: &str) -> (f64, Vec<String>) {
    let mut score = 0.0;
    let mut matched = Vec::new();
    for indicator in &rule.indicators {
        let hit = match indicator.kind.as_str() {
            "host" | "url" => urls.iter().any(|u| u.contains(&indicator.pattern)),
            "regex_url" => Regex::new(&indicator.pattern)
                .ok()
                .map(|re| urls.iter().any(|u| re.is_match(u)))
                .unwrap_or(false),
            "code" => code_blob.contains(&indicator.pattern),
            "regex_code" => Regex::new(&indicator.pattern)
                .ok()
                .map(|re| re.is_match(code_blob))
                .unwrap_or(false),
            _ => false,
        };
        if hit {
            score += indicator.weight;
            matched.push(format!("{}:{}", indicator.kind, indicator.pattern));
        }
    }
    (score, matched)
}

pub fn gdpr_config_dir() -> Option<PathBuf> {
    if let Ok(xdg_config_home) = env::var("XDG_CONFIG_HOME") {
        let trimmed = xdg_config_home.trim();
        if !trimmed.is_empty() {
            return Some(PathBuf::from(trimmed).join("gdpr"));
        }
    }
    ProjectDirs::from("", "", "gdpr").map(|d| d.config_dir().to_path_buf())
}

pub fn gdpr_data_dir() -> Option<PathBuf> {
    if let Ok(xdg_data_home) = env::var("XDG_DATA_HOME") {
        let trimmed = xdg_data_home.trim();
        if !trimmed.is_empty() {
            return Some(PathBuf::from(trimmed).join("gdpr"));
        }
    }
    if let Ok(xdg_config_home) = env::var("XDG_CONFIG_HOME") {
        let trimmed = xdg_config_home.trim();
        if !trimmed.is_empty() {
            // If only XDG_CONFIG_HOME is provided, keep rules cache alongside config
            // so macOS users can force ~/.config-style layouts consistently.
            return Some(PathBuf::from(trimmed).join("gdpr"));
        }
    }
    ProjectDirs::from("", "", "gdpr").map(|d| d.data_local_dir().to_path_buf())
}

fn default_sources() -> RulesSourcesConfig {
    RulesSourcesConfig {
        sources: vec![
            SourceConfig {
                id: "easyprivacy".to_string(),
                enabled: false,
                url: "https://raw.githubusercontent.com/easylist/easylist/gh-pages/easyprivacy.txt".to_string(),
            },
            SourceConfig {
                id: "wordpress-metadata".to_string(),
                enabled: false,
                url: "https://api.wordpress.org/plugins/info/1.2/?action=query_plugins&request[page]=1&request[per_page]=250".to_string(),
            },
            SourceConfig {
                id: "blogmojo-snapshot".to_string(),
                enabled: true,
                url: "https://www.blogmojo.de/wordpress-plugins-dsgvo/".to_string(),
            },
        ],
    }
}

fn now_unix_seconds_string() -> String {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs().to_string())
        .unwrap_or_else(|_| "0".to_string())
}

fn utf8_safe_window(s: &str, center: usize, radius: usize) -> &str {
    let mut start = center.saturating_sub(radius);
    let mut end = std::cmp::min(s.len(), center.saturating_add(radius));
    while start > 0 && !s.is_char_boundary(start) {
        start -= 1;
    }
    while end < s.len() && !s.is_char_boundary(end) {
        end += 1;
    }
    &s[start..end]
}

fn migrate_sources_config(mut cfg: RulesSourcesConfig) -> RulesSourcesConfig {
    for source in &mut cfg.sources {
        match source.id.as_str() {
            "easyprivacy" => {
                source.url =
                    "https://raw.githubusercontent.com/easylist/easylist/gh-pages/easyprivacy.txt"
                        .to_string();
            }
            "wordpress-metadata" => {
                source.url = "https://api.wordpress.org/plugins/info/1.2/?action=query_plugins&request[page]=1&request[per_page]=250".to_string();
            }
            "blogmojo-snapshot" => {
                source.url = "https://www.blogmojo.de/wordpress-plugins-dsgvo/".to_string();
            }
            _ => {}
        }
    }
    cfg
}

fn source_enabled(cfg: &RulesSourcesConfig, id: &str) -> bool {
    cfg.sources
        .iter()
        .find(|s| s.id == id)
        .map(|s| s.enabled)
        .unwrap_or(false)
}

pub fn ensure_sources_config() -> anyhow::Result<RulesSourcesConfig> {
    let config_dir = gdpr_config_dir().ok_or_else(|| anyhow::anyhow!("could not resolve config dir"))?;
    fs::create_dir_all(&config_dir)?;
    let config_path = config_dir.join("rules-sources.toml");
    if !config_path.exists() {
        let default = default_sources();
        fs::write(&config_path, toml::to_string_pretty(&default)?)?;
        return Ok(default);
    }
    let body = fs::read_to_string(&config_path)?;
    let cfg: RulesSourcesConfig = toml::from_str(&body)?;
    let migrated = migrate_sources_config(cfg);
    fs::write(&config_path, toml::to_string_pretty(&migrated)?)?;
    Ok(migrated)
}

pub async fn run_rules_update(selected_sources: &[String]) -> anyhow::Result<Vec<PathBuf>> {
    let cfg = ensure_sources_config()?;
    let data_dir = gdpr_data_dir().ok_or_else(|| anyhow::anyhow!("could not resolve data dir"))?;
    let cache_dir = data_dir.join("rules-cache");
    fs::create_dir_all(&cache_dir)?;
    let client = reqwest::Client::new();
    let selected = selected_sources.iter().cloned().collect::<HashSet<_>>();
    let mut written = Vec::new();

    for source in cfg.sources {
        if !source.enabled && selected.is_empty() {
            continue;
        }
        if !selected.is_empty() && !selected.contains(&source.id) {
            continue;
        }
        let resp = client.get(&source.url).send().await?;
        let text = resp.text().await?;
        let out_path = cache_dir.join(format!("{}.json", source.id));

        let payload = if source.id == "easyprivacy" {
            let valid_host_re =
                Regex::new(r"^[a-z0-9][a-z0-9.-]*\.[a-z]{2,}$").expect("valid host regex");
            let domains = text
                .lines()
                .filter_map(|line| line.strip_prefix("||"))
                .filter_map(|line| line.split('^').next())
                .map(str::trim)
                .filter(|line| !line.is_empty() && !line.starts_with('!'))
                .map(|line| line.trim_start_matches('.').to_ascii_lowercase())
                .filter(|line| !line.contains('*') && !line.contains('/') && !line.contains('$'))
                .filter(|line| valid_host_re.is_match(line))
                .take(50_000)
                .collect::<Vec<_>>();
            let mut grouped = std::collections::BTreeMap::<(String, String), Vec<String>>::new();
            for domain in domains {
                let service = infer_service_name(&domain);
                let category = infer_tracker_category(&domain);
                grouped.entry((service, category)).or_default().push(domain);
            }
            let services = grouped
                .into_iter()
                .map(|((service_id, category_guess), mut domains)| {
                    domains.sort();
                    domains.dedup();
                    CachedTrackerService {
                        service_id,
                        category_guess,
                        domains,
                    }
                })
                .collect::<Vec<_>>();
            serde_json::to_value(CachedTrackersCatalog {
                schema: "gdpr.rules.trackers.v2".to_string(),
                source: source.id,
                source_url: source.url,
                attribution: "The EasyList authors (https://easylist.to/)".to_string(),
                license: "GPL-3.0-or-later OR CC-BY-SA-3.0".to_string(),
                generated_at: now_unix_seconds_string(),
                services,
            })?
        } else if source.id == "wordpress-metadata" {
            let parsed = serde_json::from_str::<serde_json::Value>(&text).ok();
            let plugins = parsed
                .as_ref()
                .and_then(|v| v.get("plugins"))
                .and_then(|v| v.as_array())
                .map(|arr| {
                    arr.iter()
                        .map(|p| {
                            serde_json::json!({
                                "slug": p.get("slug"),
                                "name": p.get("name"),
                                "version": p.get("version"),
                                "author": p.get("author"),
                                "homepage": p.get("homepage")
                            })
                        })
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default();
            serde_json::json!({
                "schema": "gdpr.wordpress.metadata.v1",
                "source": source.id,
                "source_url": source.url,
                "note": "Metadata-only source. No GDPR compliance classification. Disabled by default.",
                "plugins": plugins,
                "plugins_count": plugins.len()
            })
        } else if source.id == "blogmojo-snapshot" {
            let body_lower = text.to_ascii_lowercase();
            let slug_re = Regex::new(r"wordpress\.org/plugins/([a-z0-9-]{3,})/?").expect("valid regex");
            let mut slugs = HashSet::new();
            let mut mapped = Vec::new();
            for cap in slug_re.captures_iter(&body_lower) {
                if let Some(m) = cap.get(1) {
                    let slug = m.as_str().to_string();
                    if slugs.insert(slug.clone()) {
                        let idx = m.start();
                        let window = utf8_safe_window(&body_lower, idx, 180);
                        let tags = infer_blogmojo_risk_tags(window);
                        let severity = if tags.iter().any(|t| t == "tracking") {
                            "high"
                        } else if tags.iter().any(|t| t == "newsletter" || t == "social") {
                            "warn"
                        } else {
                            "info"
                        };
                        mapped.push(CachedWordpressRiskPlugin {
                            slug,
                            risk_tags: tags,
                            severity: severity.to_string(),
                        });
                    }
                }
            }
            serde_json::to_value(CachedWordpressRiskCatalog {
                schema: "gdpr.rules.wordpress_risk.v2".to_string(),
                source: source.id,
                source_url: source.url,
                classification: "curated-risk-snapshot".to_string(),
                generated_at: now_unix_seconds_string(),
                plugins: mapped,
            })?
        } else {
            serde_json::json!({
                "source": source.id,
                "source_url": source.url,
                "payload": text
            })
        };

        fs::write(&out_path, serde_json::to_string_pretty(&payload)?)?;
        written.push(out_path);
    }

    Ok(written)
}

pub async fn bootstrap_rules_cache_if_missing() -> anyhow::Result<bool> {
    let data_dir = gdpr_data_dir().ok_or_else(|| anyhow::anyhow!("could not resolve data dir"))?;
    let cache_dir = data_dir.join("rules-cache");
    if cache_dir.exists() {
        let has_any = fs::read_dir(&cache_dir)?
            .filter_map(|e| e.ok())
            .any(|entry| entry.path().extension().and_then(|s| s.to_str()) == Some("json"));
        if has_any {
            return Ok(false);
        }
    }
    let _ = run_rules_update(&[]).await?;
    Ok(true)
}

#[derive(Deserialize)]
struct EasyPrivacySnapshot {
    #[serde(default)]
    domains: Vec<String>,
    #[serde(default)]
    service_map: Vec<EasyPrivacyServiceEntry>,
    #[serde(default)]
    services: Vec<CachedTrackerService>,
}

#[derive(Deserialize)]
struct EasyPrivacyServiceEntry {
    domain: String,
    service: String,
    #[allow(dead_code)]
    category_guess: String,
}

pub fn detect_easyprivacy_runtime_hits(evidence: &[Evidence]) -> Vec<Finding> {
    let cfg = match ensure_sources_config() {
        Ok(c) => c,
        Err(_) => return Vec::new(),
    };
    if !source_enabled(&cfg, "easyprivacy") {
        return Vec::new();
    }

    let data_dir = match gdpr_data_dir() {
        Some(p) => p,
        None => return Vec::new(),
    };
    let path = data_dir.join("rules-cache").join("easyprivacy.json");
    let body = match fs::read_to_string(path) {
        Ok(b) => b,
        Err(_) => return Vec::new(),
    };
    let snapshot: EasyPrivacySnapshot = match serde_json::from_str(&body) {
        Ok(s) => s,
        Err(_) => return Vec::new(),
    };

    let mut domains = snapshot.domains.into_iter().collect::<HashSet<_>>();
    for item in &snapshot.service_map {
        domains.insert(item.domain.clone());
    }
    let mut domain_to_service = std::collections::HashMap::<String, String>::new();
    for item in &snapshot.service_map {
        domain_to_service.insert(item.domain.clone(), item.service.clone());
    }
    for service in &snapshot.services {
        for domain in &service.domains {
            domains.insert(domain.clone());
            domain_to_service.insert(domain.clone(), service.service_id.clone());
        }
    }

    let mut matched = Vec::new();
    let mut services = HashSet::new();
    for ev in evidence {
        for domain in &domains {
            if ev.url.contains(domain) {
                matched.push(ev.clone());
                if let Some(mapped) = domain_to_service.get(domain) {
                    services.insert(mapped.clone());
                } else {
                    services.insert(infer_service_name(domain));
                }
                break;
            }
        }
    }
    if matched.is_empty() {
        return Vec::new();
    }
    let mut service_list = services.into_iter().collect::<Vec<_>>();
    service_list.sort();
    let confidence = if service_list.len() >= 3 {
        "high"
    } else if service_list.len() >= 1 {
        "medium"
    } else {
        "low"
    };
    vec![Finding {
        tech_id: "easyprivacy-tracker-matches".to_string(),
        category: "tracking".to_string(),
        severity: "high".to_string(),
        title: "Tracker domains matched from EasyPrivacy".to_string(),
        description: format!(
            "Matched services: {} | source: EasyPrivacy domain feed (mapped heuristically)",
            service_list.join(", ")
        ),
        confidence: confidence.to_string(),
        evidence: matched.into_iter().take(30).collect(),
    }]
}

fn infer_service_name(domain: &str) -> String {
    let domain = normalize_to_host(domain);
    let parts = domain.split('.').collect::<Vec<_>>();
    if parts.len() >= 2 && parts[parts.len() - 1].len() >= 2 {
        parts[parts.len() - 2].to_string()
    } else {
        domain.to_string()
    }
}

fn infer_tracker_category(domain: &str) -> String {
    let domain = normalize_to_host(domain);
    let d = domain.to_ascii_lowercase();
    if d.contains("analytics") || d.contains("stats") {
        "analytics".to_string()
    } else if d.contains("ads") || d.contains("adservice") || d.contains("doubleclick") {
        "advertising".to_string()
    } else if d.contains("pixel") || d.contains("track") {
        "tracking".to_string()
    } else {
        "unknown".to_string()
    }
}

fn normalize_to_host(input: &str) -> String {
    if let Ok(url) = Url::parse(input) {
        if let Some(host) = url.host_str() {
            return host.to_ascii_lowercase();
        }
    }
    input
        .trim()
        .trim_start_matches('.')
        .trim_start_matches('|')
        .to_ascii_lowercase()
}

fn infer_blogmojo_risk_tags(window: &str) -> Vec<String> {
    let mut tags = Vec::new();
    let add = |tags: &mut Vec<String>, tag: &str| {
        if !tags.iter().any(|t| t == tag) {
            tags.push(tag.to_string());
        }
    };
    if window.contains("analytics") || window.contains("tracking") {
        add(&mut tags, "tracking");
    }
    if window.contains("map") || window.contains("google maps") {
        add(&mut tags, "maps");
    }
    if window.contains("facebook") || window.contains("social") {
        add(&mut tags, "social");
    }
    if window.contains("youtube") || window.contains("video") {
        add(&mut tags, "video-embed");
    }
    if window.contains("newsletter") || window.contains("mail") {
        add(&mut tags, "newsletter");
    }
    if tags.is_empty() {
        tags.push("blogmojo-listed".to_string());
    }
    tags
}
