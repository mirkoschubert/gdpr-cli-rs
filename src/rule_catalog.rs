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

pub fn known_host_rules() -> Vec<HostRule> {
    serde_json::from_str(include_str!("rules/known_hosts.json"))
        .expect("known_hosts.json must be valid")
}
