use directories::ProjectDirs;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fs;
use std::path::PathBuf;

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

#[derive(Debug, Clone, Deserialize)]
pub struct WordpressRiskCatalog {
    pub plugins: Vec<WordpressRiskPlugin>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct WordpressRiskPlugin {
    pub slug: String,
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
    ProjectDirs::from("", "", "gdpr").map(|d| d.config_dir().to_path_buf())
}

pub fn gdpr_data_dir() -> Option<PathBuf> {
    ProjectDirs::from("", "", "gdpr").map(|d| d.data_local_dir().to_path_buf())
}

fn default_sources() -> RulesSourcesConfig {
    RulesSourcesConfig {
        sources: vec![
            SourceConfig {
                id: "easyprivacy".to_string(),
                enabled: true,
                url: "https://raw.githubusercontent.com/easylist/easylist/gh-pages/easyprivacy.txt".to_string(),
            },
            SourceConfig {
                id: "wordpress-metadata".to_string(),
                enabled: true,
                url: "https://api.wordpress.org/plugins/info/1.0/?action=query_plugins".to_string(),
            },
            SourceConfig {
                id: "blogmojo-snapshot".to_string(),
                enabled: false,
                url: "https://www.blogmojo.de/wordpress-plugins-dsgvo/".to_string(),
            },
        ],
    }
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
    Ok(cfg)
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
            let domains = text
                .lines()
                .filter_map(|line| line.strip_prefix("||"))
                .filter_map(|line| line.split('^').next())
                .map(str::trim)
                .filter(|line| !line.is_empty() && !line.starts_with('!'))
                .take(50_000)
                .map(|d| d.to_string())
                .collect::<Vec<_>>();
            serde_json::json!({
                "source": source.id,
                "source_url": source.url,
                "attribution": "The EasyList authors (https://easylist.to/)",
                "license": "GPL-3.0-or-later OR CC-BY-SA-3.0",
                "domains": domains
            })
        } else if source.id == "wordpress-metadata" {
            serde_json::json!({
                "source": source.id,
                "source_url": source.url,
                "note": "Metadata-only source. No GDPR compliance classification.",
                "payload": text
            })
        } else if source.id == "blogmojo-snapshot" {
            let slug_re = Regex::new(r"(?:plugin|plugins)/([a-z0-9-]{3,})").expect("valid regex");
            let mut slugs = HashSet::new();
            for cap in slug_re.captures_iter(&text.to_ascii_lowercase()) {
                if let Some(m) = cap.get(1) {
                    slugs.insert(m.as_str().to_string());
                }
            }
            serde_json::json!({
                "source": source.id,
                "source_url": source.url,
                "classification": "curated-risk-snapshot",
                "risk_tag": "blogmojo-listed",
                "slugs": slugs.into_iter().collect::<Vec<_>>()
            })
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
