use anyhow::Result;
use clap::Parser;
use gdpr_cli_rs::cli::{Cli, Commands, OutputFormat};
use gdpr_cli_rs::detectors::detect_findings;
use gdpr_cli_rs::dynamic_scan::run_dynamic_scan;
use gdpr_cli_rs::model::Finding;
use gdpr_cli_rs::report_human::{HumanReportRenderer, ReportRenderer, ReportView};
use gdpr_cli_rs::run_detection_on_file;
use gdpr_cli_rs::static_scan::normalize_scan_url;
use gdpr_cli_rs::static_scan::run_static_scan;
use indicatif::{ProgressBar, ProgressStyle};
use std::fs;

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

            let (findings, summary, display_url, dynamic_used) = if let Some(input_file) = scan.input_file.as_deref() {
                if let Some(pb) = &progress {
                    pb.set_message("Loading local input file...");
                }
                (
                    run_detection_on_file(&normalized_base_url, input_file)?,
                    None,
                    base_url.clone(),
                    false,
                )
            } else {
                let scan_url = scan.url.as_deref().ok_or_else(|| {
                    anyhow::anyhow!("please provide a URL or use --input-file <path>")
                })?;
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
                (
                    detect_findings(&normalized_scan_url, &evidence),
                    Some(summary),
                    scan_url.to_string(),
                    dynamic_used,
                )
            };
            if let Some(pb) = &progress {
                pb.finish_and_clear();
            }
            let findings = filter_findings_for_selected_sections(findings, &scan);

            if let Some(out_path) = scan.out.as_deref() {
                let json = serde_json::to_string_pretty(&findings)?;
                fs::write(out_path, json)?;
            }

            if scan.output == OutputFormat::Json {
                println!("{}", serde_json::to_string_pretty(&findings)?);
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
    }

    Ok(())
}
