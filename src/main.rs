use anyhow::Result;
use clap::Parser;
use gdpr_cli_rs::baseline::run_baseline;
use gdpr_cli_rs::cli::{BaselineSubcommand, Cli, Commands, OutputFormat, RulesSubcommand};
use gdpr_cli_rs::detectors::detect_findings;
use gdpr_cli_rs::dynamic_scan::run_dynamic_scan;
use gdpr_cli_rs::model::Finding;
use gdpr_cli_rs::report_human::{HumanReportRenderer, ReportRenderer, ReportView};
use gdpr_cli_rs::rule_catalog::{
    bootstrap_rules_cache_if_missing, detect_easyprivacy_runtime_hits, run_rules_update,
};
use gdpr_cli_rs::run_detection_on_file;
use gdpr_cli_rs::static_scan::ScanSummary;
use gdpr_cli_rs::static_scan::normalize_scan_url;
use gdpr_cli_rs::static_scan::run_static_scan;
use indicatif::{ProgressBar, ProgressStyle};
use serde::Serialize;
use std::collections::BTreeMap;
use std::fs;
use url::Url;

#[derive(Serialize)]
struct JsonEvidence {
    url: String,
    host: Option<String>,
    kind: String,
}

#[derive(Serialize)]
struct JsonFinding {
    tech_id: String,
    category: String,
    severity: String,
    confidence: String,
    title: String,
    description: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    matched_indicators: Vec<String>,
    score: Option<f64>,
    threshold: Option<f64>,
    confidence_reason: Option<String>,
    evidence_count: usize,
    evidence: Vec<JsonEvidence>,
}

#[derive(Serialize)]
struct JsonScanMeta {
    input_url: String,
    normalized_url: String,
    final_url: String,
    browser_analysis_used: bool,
    mode: String,
}

#[derive(Serialize)]
struct JsonSummary {
    findings_total: usize,
    by_severity: BTreeMap<String, usize>,
    by_category: BTreeMap<String, usize>,
}

#[derive(Serialize)]
struct JsonReport {
    scan: JsonScanMeta,
    page: Option<ScanSummary>,
    summary: JsonSummary,
    checks: JsonChecks,
    findings: Vec<JsonFinding>,
}

#[derive(Serialize, Default)]
struct JsonChecks {
    fonts: FontsCheck,
    wordpress: WordpressCheck,
    analytics: AnalyticsCheck,
    prefetching: PrefetchingCheck,
}

#[derive(Serialize, Default)]
struct FontsCheck {
    families: Vec<String>,
    styles: Vec<String>,
    weights: Vec<String>,
}

#[derive(Serialize, Default)]
struct WordpressCheck {
    plugin_slugs: Vec<String>,
    plugin_names: Vec<String>,
    theme_slugs: Vec<String>,
    matched_urls: Vec<String>,
    gdpr_statuses: Vec<String>,
    categories: Vec<String>,
    cookies: Vec<String>,
    avg_risk_score: Option<u32>,
    risk_tags: Vec<String>,
}

#[derive(Serialize, Default)]
struct AnalyticsCheck {
    ga_ids: Vec<String>,
    gtm_ids: Vec<String>,
    matomo_ids: Vec<String>,
    anonymize_ip: bool,
    force_ssl: bool,
}

#[derive(Serialize, Default)]
struct PrefetchingCheck {
    dns_prefetch_hosts: Vec<String>,
    preconnect_hosts: Vec<String>,
    prefetch_urls: Vec<String>,
}

fn host_of(url: &str) -> Option<String> {
    Url::parse(url)
        .ok()
        .and_then(|parsed| parsed.host_str().map(|h| h.to_string()))
}

fn to_json_report(
    input_url: &str,
    normalized_url: &str,
    final_url: &str,
    mode: &str,
    browser_analysis_used: bool,
    page_summary: Option<&ScanSummary>,
    findings: &[Finding],
) -> JsonReport {
    let mut by_severity = BTreeMap::<String, usize>::new();
    let mut by_category = BTreeMap::<String, usize>::new();
    for finding in findings {
        *by_severity.entry(finding.severity.clone()).or_insert(0) += 1;
        *by_category.entry(finding.category.clone()).or_insert(0) += 1;
    }

    let checks = extract_checks(findings);
    let findings = findings
        .iter()
        .map(to_json_finding)
        .collect::<Vec<_>>();

    JsonReport {
        scan: JsonScanMeta {
            input_url: input_url.to_string(),
            normalized_url: normalized_url.to_string(),
            final_url: final_url.to_string(),
            browser_analysis_used,
            mode: mode.to_string(),
        },
        page: page_summary.cloned(),
        summary: JsonSummary {
            findings_total: findings.len(),
            by_severity,
            by_category,
        },
        checks,
        findings,
    }
}

fn parse_pipe_field(description: &str, prefix: &str) -> Vec<String> {
    description
        .split('|')
        .map(str::trim)
        .find(|p| p.starts_with(prefix))
        .map(|part| {
            part.trim_start_matches(prefix)
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty() && *s != "-")
                .map(|s| s.to_string())
                .collect::<Vec<_>>()
        })
        .unwrap_or_default()
}

fn parse_bool_field(description: &str, key: &str) -> bool {
    description.contains(&format!("{key}: detected"))
}

fn merge_unique(target: &mut Vec<String>, incoming: Vec<String>) {
    for value in incoming {
        if !target.contains(&value) {
            target.push(value);
        }
    }
    target.sort();
}

fn to_json_finding(f: &Finding) -> JsonFinding {
    let mut matched_indicators = Vec::new();
    let mut score = None;
    let mut threshold = None;
    let mut confidence_reason = None;
    if f.description.contains("matched_indicators:") {
        let parts = f.description.split('|').map(str::trim).collect::<Vec<_>>();
        for part in parts {
            if let Some(rest) = part.strip_prefix("matched_indicators: ") {
                matched_indicators = rest
                    .split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(|s| s.to_string())
                    .collect();
            }
            if let Some(rest) = part.strip_prefix("score: ") {
                score = rest.split_whitespace().next().and_then(|v| v.parse::<f64>().ok());
            }
            if let Some(rest) = part.strip_prefix("threshold: ") {
                threshold = rest.split_whitespace().next().and_then(|v| v.parse::<f64>().ok());
            }
        }
        confidence_reason = Some("weighted-indicator-score".to_string());
    }
    JsonFinding {
        tech_id: f.tech_id.clone(),
        category: f.category.clone(),
        severity: f.severity.clone(),
        confidence: f.confidence.clone(),
        title: f.title.clone(),
        description: f.description.clone(),
        matched_indicators,
        score,
        threshold,
        confidence_reason,
        evidence_count: f.evidence.len(),
        evidence: f
            .evidence
            .iter()
            .map(|ev| JsonEvidence {
                url: ev.url.clone(),
                host: host_of(&ev.url),
                kind: ev.kind.clone(),
            })
            .collect(),
    }
}

fn extract_checks(findings: &[Finding]) -> JsonChecks {
    let mut checks = JsonChecks::default();
    for finding in findings {
        match finding.tech_id.as_str() {
            "font-family-style-details" => {
                checks.fonts.families = parse_pipe_field(&finding.description, "Families: ");
                checks.fonts.styles = parse_pipe_field(&finding.description, "Styles: ");
                checks.fonts.weights = parse_pipe_field(&finding.description, "Weights: ");
            }
            "wordpress-theme-plugin-details" => {
                merge_unique(
                    &mut checks.wordpress.theme_slugs,
                    parse_pipe_field(&finding.description, "Themes: "),
                );
                merge_unique(
                    &mut checks.wordpress.plugin_slugs,
                    parse_pipe_field(&finding.description, "Plugins: "),
                );
                merge_unique(
                    &mut checks.wordpress.matched_urls,
                    finding.evidence.iter().map(|e| e.url.clone()).collect(),
                );
            }
            "analytics-config-details" => {
                checks.analytics.ga_ids = parse_pipe_field(&finding.description, "GA IDs: ");
                checks.analytics.gtm_ids = parse_pipe_field(&finding.description, "GTM IDs: ");
                checks.analytics.matomo_ids = parse_pipe_field(&finding.description, "Matomo site IDs: ");
                checks.analytics.anonymize_ip = parse_bool_field(&finding.description, "anonymize_ip");
                checks.analytics.force_ssl = parse_bool_field(&finding.description, "force_ssl");
            }
            "prefetch-hints" => {
                checks.prefetching.prefetch_urls =
                    finding.evidence.iter().map(|e| e.url.clone()).collect();
                for ev in &finding.evidence {
                    match ev.kind.as_str() {
                        "dns_prefetch" => {
                            if let Some(h) = host_of(&ev.url) {
                                checks.prefetching.dns_prefetch_hosts.push(h);
                            }
                        }
                        "preconnect" => {
                            if let Some(h) = host_of(&ev.url) {
                                checks.prefetching.preconnect_hosts.push(h);
                            }
                        }
                        _ => {}
                    }
                }
            }
            "wordpress-risk-map-match" => {
                merge_unique(
                    &mut checks.wordpress.plugin_names,
                    parse_pipe_field(&finding.description, "Plugins: "),
                );
                merge_unique(
                    &mut checks.wordpress.plugin_slugs,
                    parse_pipe_field(&finding.description, "Slugs: "),
                );
                merge_unique(
                    &mut checks.wordpress.gdpr_statuses,
                    parse_pipe_field(&finding.description, "Status: "),
                );
                merge_unique(
                    &mut checks.wordpress.categories,
                    parse_pipe_field(&finding.description, "Categories: "),
                );
                merge_unique(
                    &mut checks.wordpress.cookies,
                    parse_pipe_field(&finding.description, "Cookies: "),
                );
                merge_unique(
                    &mut checks.wordpress.risk_tags,
                    parse_pipe_field(&finding.description, "Risk tags: "),
                );
                checks.wordpress.avg_risk_score = finding
                    .description
                    .split('|')
                    .map(str::trim)
                    .find_map(|part| part.strip_prefix("Avg score: "))
                    .and_then(|value| value.parse::<u32>().ok())
                    .or(checks.wordpress.avg_risk_score);
            }
            _ => {}
        }
    }
    checks
}

fn filter_findings_for_selected_sections(findings: Vec<Finding>, scan: &gdpr_cli_rs::cli::ScanArgs) -> Vec<Finding> {
    let selected = scan.fonts || scan.ssl || scan.prefetching || scan.analytics;
    if !selected {
        return findings;
    }
    findings
        .into_iter()
        .filter(|f| {
            (scan.fonts && f.category == "fonts")
                || (scan.analytics
                    && (f.category == "tracking"
                        || f.category == "analytics"
                        || f.tech_id.contains("analytics")
                        || f.tech_id.contains("tag-manager")
                        || f.tech_id.contains("matomo")))
                || (scan.prefetching
                    && (f.category == "network"
                        || f.category == "prefetching"
                        || f.tech_id.contains("prefetch")
                        || f.tech_id.contains("preconnect")))
                || (scan.ssl && f.category == "ssl")
        })
        .collect()
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();

    match cli.command {
        Commands::Scan(scan) => {
            let show_progress = scan.output != OutputFormat::Json;
            let progress = if show_progress && !scan.mute {
                let pb = ProgressBar::new_spinner();
                let style = ProgressStyle::with_template("{spinner} {msg}")?;
                pb.set_style(style);
                pb.enable_steady_tick(std::time::Duration::from_millis(80));
                Some(pb)
            } else {
                None
            };
            if scan.verbose && scan.mute {
                anyhow::bail!("choose either --verbose or --mute, not both");
            }
            let base_url = scan
                .url
                .clone()
                .unwrap_or_else(|| "https://example.com".to_string());
            let normalized_base_url = normalize_scan_url(&base_url).unwrap_or(base_url.clone());

            let (findings, summary, display_url, normalized_url, dynamic_used, mode) = if let Some(input_file) = scan.input_file.as_deref() {
                if let Some(pb) = &progress {
                    pb.set_message("Loading local input file...");
                }
                (
                    run_detection_on_file(&normalized_base_url, input_file)?,
                    None,
                    base_url.clone(),
                    normalized_base_url.clone(),
                    false,
                    "input-file".to_string(),
                )
            } else {
                let scan_url = scan.url.as_deref().ok_or_else(|| {
                    anyhow::anyhow!("please provide a URL or use --input-file <path>")
                })?;
                if let Err(err) = bootstrap_rules_cache_if_missing().await {
                    if !scan.mute {
                        eprintln!("[warn] could not bootstrap rules cache: {err}");
                    }
                }
                let normalized_scan_url = normalize_scan_url(scan_url)?;
                if let Some(pb) = &progress {
                    pb.set_message("Checking URL and loading static assets...");
                }
                let (mut evidence, summary) = run_static_scan(&normalized_scan_url).await?;
                if let Some(pb) = &progress {
                    pb.set_message("Running browser-backed analysis...");
                }
                let mut dynamic_used = false;
                match run_dynamic_scan(&normalized_scan_url).await {
                    Ok(mut dynamic_evidence) => {
                        evidence.append(&mut dynamic_evidence);
                        dynamic_used = true;
                    }
                    Err(err) => {
                        if show_progress && !scan.mute {
                            eprintln!(
                                "[warn] browser-backed analysis failed, continuing with static findings only: {err}"
                            );
                        }
                    }
                }
                let mut runtime_rules_findings = detect_easyprivacy_runtime_hits(&evidence);
                let mut findings = detect_findings(&normalized_scan_url, &evidence);
                findings.append(&mut runtime_rules_findings);
                (
                    findings,
                    Some(summary),
                    scan_url.to_string(),
                    normalized_scan_url,
                    dynamic_used,
                    "live-url".to_string(),
                )
            };
            if let Some(pb) = &progress {
                pb.finish_and_clear();
            }
            let findings = filter_findings_for_selected_sections(findings, &scan);

            if let Some(out_path) = scan.out.as_deref() {
                let final_url = summary
                    .as_ref()
                    .map(|s| s.final_url.clone())
                    .unwrap_or_else(|| display_url.clone());
                let report = to_json_report(
                    &display_url,
                    &normalized_url,
                    &final_url,
                    &mode,
                    dynamic_used,
                    summary.as_ref(),
                    &findings,
                );
                let json = serde_json::to_string_pretty(&report)?;
                fs::write(out_path, json)?;
            }

            if scan.output == OutputFormat::Json {
                let final_url = summary
                    .as_ref()
                    .map(|s| s.final_url.clone())
                    .unwrap_or_else(|| display_url.clone());
                let report = to_json_report(
                    &display_url,
                    &normalized_url,
                    &final_url,
                    &mode,
                    dynamic_used,
                    summary.as_ref(),
                    &findings,
                );
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                let renderer = HumanReportRenderer;
                renderer.render(&ReportView {
                    scan_url: &display_url,
                    browser_analysis_used: dynamic_used,
                    summary: summary.as_ref(),
                    findings: &findings,
                    mute: scan.mute,
                });
            }
        }
        Commands::Rules(rules) => match rules.command {
            RulesSubcommand::Update(args) => {
                let written = run_rules_update(&args.sources).await?;
                let payload = serde_json::json!({
                    "updated": written.iter().map(|p| p.to_string_lossy().to_string()).collect::<Vec<_>>()
                });
                println!("{}", serde_json::to_string_pretty(&payload)?);
            }
        },
        Commands::Baseline(baseline) => match baseline.command {
            BaselineSubcommand::Run(args) => {
                let report = run_baseline(&args.websites, &args.examples).await?;
                let body = serde_json::to_string_pretty(&report)?;
                fs::write(&args.out, &body)?;
                println!("{body}");
            }
        },
    }

    Ok(())
}
