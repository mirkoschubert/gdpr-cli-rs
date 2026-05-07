use crate::checks::types::CheckInput;
use crate::checks::evaluate_all;
use crate::detectors::detect_findings;
use crate::dynamic_scan::run_dynamic_scan;
use crate::model::{Evidence, Finding};
use crate::report::model::{FindingsSummary, ReportModel, ScanMeta};
use crate::static_scan::{collect_document_evidence_for_test, normalize_scan_url, run_static_scan, ScanSummary};
use anyhow::{Context, Result};
use std::fs;

#[derive(Debug, Clone)]
pub struct PipelineResult {
    pub findings: Vec<Finding>,
    pub evidence: Vec<Evidence>,
    pub summary: Option<ScanSummary>,
    pub report_model: ReportModel,
}

pub async fn run_pipeline(
    input_url: &str,
    input_file: Option<&str>,
    enable_dynamic_for_live: bool,
) -> Result<PipelineResult> {
    let normalized_input = normalize_scan_url(input_url).unwrap_or_else(|_| input_url.to_string());

    let (mode, final_url, summary, evidence, browser_analysis_used) = if let Some(path) = input_file {
        let html =
            fs::read_to_string(path).with_context(|| format!("could not read input file: {path}"))?;
        (
            "input-file".to_string(),
            normalized_input.clone(),
            None,
            collect_document_evidence_for_test(&normalized_input, &html),
            false,
        )
    } else {
        let normalized_scan_url = normalize_scan_url(input_url)?;
        let (mut evidence, summary) = run_static_scan(&normalized_scan_url).await?;
        let mut dynamic_used = false;
        if enable_dynamic_for_live
            && let Ok(mut dynamic_evidence) = run_dynamic_scan(&normalized_scan_url).await
        {
            evidence.append(&mut dynamic_evidence);
            dynamic_used = true;
        }
        let final_url = summary.final_url.clone();
        (
            "live-url".to_string(),
            final_url,
            Some(summary),
            evidence,
            dynamic_used,
        )
    };

    let findings = detect_findings(&normalized_input, &evidence);
    let checks = evaluate_all(&CheckInput {
        input_url,
        normalized_url: &normalized_input,
        final_url: &final_url,
        mode: &mode,
        browser_analysis_used,
        page_summary: summary.as_ref(),
        evidence: &evidence,
        findings: &findings,
    });

    let report_model = ReportModel {
        scan: ScanMeta {
            input_url: input_url.to_string(),
            normalized_url: normalized_input.clone(),
            final_url,
            browser_analysis_used,
            mode,
        },
        page: summary.clone(),
        summary: FindingsSummary::from_findings(&findings),
        checks,
        findings: findings.clone(),
    };

    Ok(PipelineResult {
        findings,
        evidence,
        summary,
        report_model,
    })
}
