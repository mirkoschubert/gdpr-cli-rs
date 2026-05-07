use crate::checks::types::ChecksReport;
use crate::model::Finding;
use crate::static_scan::ScanSummary;
use serde::Serialize;
use std::collections::BTreeMap;

#[derive(Debug, Clone, Serialize)]
pub struct ReportModel {
    pub scan: ScanMeta,
    pub page: Option<ScanSummary>,
    pub summary: FindingsSummary,
    pub checks: ChecksReport,
    pub findings: Vec<Finding>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ScanMeta {
    pub input_url: String,
    pub normalized_url: String,
    pub final_url: String,
    pub browser_analysis_used: bool,
    pub mode: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct FindingsSummary {
    pub findings_total: usize,
    pub by_severity: BTreeMap<String, usize>,
    pub by_category: BTreeMap<String, usize>,
}

impl FindingsSummary {
    pub fn from_findings(findings: &[Finding]) -> Self {
        let mut by_severity = BTreeMap::<String, usize>::new();
        let mut by_category = BTreeMap::<String, usize>::new();
        for finding in findings {
            *by_severity.entry(finding.severity.clone()).or_insert(0) += 1;
            *by_category.entry(finding.category.clone()).or_insert(0) += 1;
        }
        Self {
            findings_total: findings.len(),
            by_severity,
            by_category,
        }
    }
}
