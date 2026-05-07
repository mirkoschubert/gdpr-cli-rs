use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Evidence {
    pub url: String,
    pub kind: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub content: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    pub tech_id: String,
    pub category: String,
    pub severity: String,
    pub title: String,
    pub description: String,
    pub confidence: String,
    pub evidence: Vec<Evidence>,
}
