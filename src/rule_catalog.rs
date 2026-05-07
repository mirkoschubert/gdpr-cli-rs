use regex::Regex;
use serde::Deserialize;

#[derive(Debug, Clone, Deserialize)]
pub struct HostRule {
    pub host: String,
    pub tech_id: String,
    pub category: String,
    pub severity: String,
    pub title: String,
    pub description: String,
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

#[derive(Debug, Clone)]
pub struct RuleCatalog {
    pub host_rules: Vec<HostRule>,
    pub weighted_rules: Vec<WeightedRule>,
    pub wordpress_risk: WordpressRiskCatalog,
}

fn parse_host_rules(body: &str, source: &str) -> Vec<HostRule> {
    serde_json::from_str(body).unwrap_or_else(|_| panic!("{source} must be valid"))
}

fn parse_weighted_rules(body: &str, source: &str) -> Vec<WeightedRule> {
    serde_json::from_str(body).unwrap_or_else(|_| panic!("{source} must be valid"))
}

pub fn load_catalog() -> RuleCatalog {
    let mut host_rules = Vec::new();
    host_rules.extend(parse_host_rules(
        include_str!("rules/trackers/known_hosts.json"),
        "rules/trackers/known_hosts.json",
    ));
    host_rules.extend(parse_host_rules(
        include_str!("rules/technology/known_hosts.json"),
        "rules/technology/known_hosts.json",
    ));

    let mut weighted_rules = Vec::new();
    weighted_rules.extend(parse_weighted_rules(
        include_str!("rules/trackers/core.json"),
        "rules/trackers/core.json",
    ));
    weighted_rules.extend(parse_weighted_rules(
        include_str!("rules/technology/core.json"),
        "rules/technology/core.json",
    ));

    let wordpress_risk: WordpressRiskCatalog =
        serde_json::from_str(include_str!("rules/wordpress/plugin_risk_map.json"))
            .expect("rules/wordpress/plugin_risk_map.json must be valid");

    RuleCatalog {
        host_rules,
        weighted_rules,
        wordpress_risk,
    }
}

pub fn known_host_rules() -> Vec<HostRule> {
    load_catalog().host_rules
}

pub fn weighted_rules() -> Vec<WeightedRule> {
    load_catalog().weighted_rules
}

pub fn wordpress_risk_catalog() -> WordpressRiskCatalog {
    load_catalog().wordpress_risk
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
