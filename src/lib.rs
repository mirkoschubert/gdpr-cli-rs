pub mod baseline;
pub mod checks;
pub mod cli;
pub mod detectors;
pub mod dynamic_scan;
pub mod model;
pub mod pipeline;
pub mod report;
pub mod report_human;
pub mod report_json;
pub mod rule_catalog;
pub mod static_scan;

use anyhow::{Context, Result};
use model::Finding;
use std::fs;

pub fn run_detection_on_html(base_url: &str, html: &str) -> Vec<Finding> {
    let normalized =
        static_scan::normalize_scan_url(base_url).unwrap_or_else(|_| "https://example.com/".to_string());
    let evidence = static_scan::collect_document_evidence_for_test(&normalized, html);
    detectors::detect_findings(&normalized, &evidence)
}

pub fn run_detection_on_file(base_url: &str, input_file: &str) -> Result<Vec<Finding>> {
    let html = fs::read_to_string(input_file)
        .with_context(|| format!("could not read input file: {input_file}"))?;
    Ok(run_detection_on_html(base_url, &html))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn run_detection_on_file_reads_fixture_html() {
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("time should work")
            .as_nanos();
        let path = std::env::temp_dir().join(format!("gdpr-cli-rs-fixture-{ts}.html"));
        let html = "<html><head><script src=\"https://www.googletagmanager.com/gtag/js?id=UA-1-1\"></script></head></html>";
        fs::write(&path, html).expect("fixture file should be writable");

        let findings =
            run_detection_on_file("https://example.com", path.to_str().expect("utf8 path"))
                .expect("detection should work");
        let ids: Vec<&str> = findings.iter().map(|f| f.tech_id.as_str()).collect();

        assert!(ids.contains(&"analytics"));
        let _ = fs::remove_file(path);
    }
}
