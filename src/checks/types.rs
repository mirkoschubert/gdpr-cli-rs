use crate::model::{Evidence, Finding};
use crate::static_scan::ScanSummary;
use serde::Serialize;

#[derive(Debug, Clone)]
pub struct CheckInput<'a> {
    pub input_url: &'a str,
    pub normalized_url: &'a str,
    pub final_url: &'a str,
    pub mode: &'a str,
    pub browser_analysis_used: bool,
    pub page_summary: Option<&'a ScanSummary>,
    pub evidence: &'a [Evidence],
    pub findings: &'a [Finding],
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct ChecksReport {
    pub information: InformationCheck,
    pub ssl: SslCheck,
    pub analytics: AnalyticsCheck,
    pub fonts: FontsCheck,
    pub prefetching: PrefetchingCheck,
    pub wordpress: WordpressCheck,
    pub consent: ConsentCheck,
    pub tracking: TrackingCheck,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct InformationCheck {
    pub host: Option<String>,
    pub title: Option<String>,
    pub description: Option<String>,
    pub generators: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct SslCheck {
    pub https_enabled: bool,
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

#[derive(Debug, Clone, Default, Serialize)]
pub struct AnalyticsCheck {
    pub ga_ids: Vec<String>,
    pub gtm_ids: Vec<String>,
    pub matomo_ids: Vec<String>,
    pub anonymize_ip: bool,
    pub force_ssl: bool,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct FontsCheck {
    pub families: Vec<String>,
    pub styles: Vec<String>,
    pub weights: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct PrefetchingCheck {
    pub dns_prefetch_hosts: Vec<String>,
    pub preconnect_hosts: Vec<String>,
    pub prefetch_urls: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct WordpressCheck {
    pub wordpress_detected: bool,
    pub plugin_slugs: Vec<String>,
    pub theme_slugs: Vec<String>,
    pub matched_urls: Vec<String>,
    pub matched_plugins: Vec<WordpressPluginRiskMatch>,
    pub unmapped_plugin_slugs: Vec<String>,
    pub gdpr_statuses: Vec<String>,
    pub categories: Vec<String>,
    pub cookies: Vec<String>,
    pub risk_tags: Vec<String>,
    pub avg_risk_score: Option<u32>,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct WordpressPluginRiskMatch {
    pub slug: String,
    pub name: Option<String>,
    pub description: Option<String>,
    pub gdpr_status: Option<String>,
    pub category: Option<String>,
    pub version_tested: Option<String>,
    pub cookies: Option<String>,
    pub risk_score: u32,
    pub severity: String,
    pub risk_tags: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct ConsentCheck {
    pub consent_signals_detected: bool,
    pub providers: Vec<String>,
    pub possible_pre_consent_tracking: bool,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct TrackingCheck {
    pub tracking_findings_total: usize,
    pub high_risk_findings: Vec<String>,
    pub third_party_hosts: Vec<String>,
}
