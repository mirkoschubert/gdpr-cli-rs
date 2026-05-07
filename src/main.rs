use anyhow::Result;
use clap::Parser;
use gdpr_cli_rs::baseline::run_baseline;
use gdpr_cli_rs::cli::{BaselineSubcommand, Cli, Commands, OutputFormat, ScanArgs};
use gdpr_cli_rs::model::Finding;
use gdpr_cli_rs::pipeline::run_pipeline;
use gdpr_cli_rs::report::model::{FindingsSummary, ReportModel};
use gdpr_cli_rs::report_human::{HumanReportRenderer, ReportRenderer, ReportView};
use gdpr_cli_rs::report_json::to_json;
use indicatif::{ProgressBar, ProgressStyle};
use std::fs;

fn filter_findings_for_selected_sections(findings: Vec<Finding>, scan: &ScanArgs) -> Vec<Finding> {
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

fn apply_filtered_report(report: ReportModel, scan: &ScanArgs) -> ReportModel {
    let filtered_findings = filter_findings_for_selected_sections(report.findings.clone(), scan);
    ReportModel {
        summary: FindingsSummary::from_findings(&filtered_findings),
        findings: filtered_findings,
        ..report
    }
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
            if scan.input_file.is_some() {
                if let Some(pb) = &progress {
                    pb.set_message("Loading local input file...");
                }
            } else {
                if let Some(pb) = &progress {
                    pb.set_message("Checking URL and loading static assets...");
                }
                if let Some(pb) = &progress {
                    pb.set_message("Running browser-backed analysis...");
                }
            }
            let scan_url = scan.url.as_deref().unwrap_or(&base_url);
            let pipeline = run_pipeline(scan_url, scan.input_file.as_deref(), true).await?;
            if let Some(pb) = &progress {
                pb.finish_and_clear();
            }
            let report = apply_filtered_report(pipeline.report_model, &scan);

            if let Some(out_path) = scan.out.as_deref() {
                let json = to_json(&report)?;
                fs::write(out_path, json)?;
            }

            if scan.output == OutputFormat::Json {
                println!("{}", to_json(&report)?);
            } else {
                let renderer = HumanReportRenderer;
                renderer.render(&ReportView {
                    report: &report,
                    mute: scan.mute,
                });
            }
        }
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
