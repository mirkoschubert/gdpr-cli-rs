pub mod cli;
pub mod detectors;
pub mod dynamic_scan;
pub mod model;
pub mod static_scan;

use model::Finding;

pub fn run_detection_on_html(base_url: &str, html: &str) -> Vec<Finding> {
    let evidence = static_scan::collect_document_evidence_for_test(base_url, html);
    detectors::detect_findings(base_url, &evidence)
}
