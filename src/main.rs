use anyhow::Result;
use clap::Parser;
use colored::control;
use colored::Colorize;
use gdpr_cli_rs::cli::{Cli, Commands, OutputFormat};
use gdpr_cli_rs::detectors::detect_findings;
use gdpr_cli_rs::dynamic_scan::run_dynamic_scan;
use gdpr_cli_rs::model::Finding;
use gdpr_cli_rs::run_detection_on_file;
use gdpr_cli_rs::static_scan::{normalize_scan_url, run_static_scan, ScanSummary};
use std::collections::BTreeMap;
use std::fs;
use std::time::{SystemTime, UNIX_EPOCH};
use url::Url;

fn host_of(input: &str) -> String {
    Url::parse(input)
        .ok()
        .and_then(|u| u.host_str().map(|h| h.to_string()))
        .unwrap_or_else(|| "-".to_string())
}

fn now_hms() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let s = secs % 86_400;
    let h = s / 3600;
    let m = (s % 3600) / 60;
    let sec = s % 60;
    format!("{h:02}:{m:02}:{sec:02}")
}

fn status(msg: &str, verbose: bool) {
    if !verbose {
        return;
    }
    println!(
        "{} {}",
        format!("[{}]", now_hms()).dimmed(),
        msg.bright_white()
    );
}

fn print_general_sections(scan_url: &str, summary: Option<&ScanSummary>) {
    println!("{}", "GENERAL INFORMATION".green().bold());
    match summary {
        Some(s) => {
            println!("  {:<16} {}", "URL:".yellow(), s.final_url);
            println!("  {:<16} {}", "Input URL:".yellow(), scan_url);
            println!(
                "  {:<16} {}",
                "Title:".yellow(),
                s.title.as_deref().unwrap_or("-")
            );
            println!(
                "  {:<16} {}",
                "Description:".yellow(),
                s.description.as_deref().unwrap_or("-")
            );
            println!(
                "  {:<16} {}",
                "Software:".yellow(),
                if s.generators.is_empty() {
                    "Unknown".to_string()
                } else {
                    s.generators.join(", ")
                }
            );
        }
        None => {
            println!("  {:<16} {}", "URL:".yellow(), scan_url);
            println!("  {:<16} {}", "Title:".yellow(), "N/A (input-file mode)");
            println!("  {:<16} {}", "Description:".yellow(), "N/A (input-file mode)");
            println!("  {:<16} {}", "Software:".yellow(), "N/A (input-file mode)");
        }
    }
    println!();

    println!("{}", "SSL CERTIFICATE".green().bold());
    match summary {
        Some(s) => {
            println!(
                "  {:<16} {}",
                "HTTPS:".yellow(),
                if s.https_enabled { "Yes" } else { "No" }
            );
            if let Some(ssl) = &s.ssl {
                println!(
                    "  {:<16} {}",
                    "Common Name:".yellow(),
                    ssl.common_name.as_deref().unwrap_or("-")
                );
                println!(
                    "  {:<16} {}",
                    "Country:".yellow(),
                    ssl.issuer_country.as_deref().unwrap_or("-")
                );
                println!(
                    "  {:<16} {}",
                    "Organization:".yellow(),
                    ssl.issuer_org.as_deref().unwrap_or("-")
                );
                println!(
                    "  {:<16} {}",
                    "Organization CN:".yellow(),
                    ssl.issuer_cn.as_deref().unwrap_or("-")
                );
                println!(
                    "  {:<16} {}",
                    "Valid from:".yellow(),
                    ssl.valid_from.as_deref().unwrap_or("-")
                );
                println!(
                    "  {:<16} {}",
                    "Valid to:".yellow(),
                    ssl.valid_to.as_deref().unwrap_or("-")
                );
                println!(
                    "  {:<16} {}",
                    "Serial Number:".yellow(),
                    ssl.serial_number.as_deref().unwrap_or("-")
                );
                println!(
                    "  {:<16} {}",
                    "FP SHA-1:".yellow(),
                    ssl.fingerprint_sha1.as_deref().unwrap_or("-")
                );
                println!(
                    "  {:<16} {}",
                    "FP SHA-256:".yellow(),
                    ssl.fingerprint_sha256.as_deref().unwrap_or("-")
                );
            }
        }
        None => println!("  {:<16} {}", "HTTPS:".yellow(), "N/A (input-file mode)"),
    }
    println!();
}

fn print_human_report(scan_url: &str, dynamic: bool, summary: Option<&ScanSummary>, findings: &[Finding], mute: bool) {
    let mut severity_counts: BTreeMap<String, usize> = BTreeMap::new();
    for f in findings {
        *severity_counts.entry(f.severity.clone()).or_insert(0) += 1;
    }

    if !mute {
        println!("{}", "SCAN REPORT".green().bold());
        println!("URL: {scan_url}");
        println!("Dynamic mode: {}", if dynamic { "on" } else { "off" });
        println!("Findings: {}", findings.len());
        if !severity_counts.is_empty() {
            let parts = severity_counts
                .iter()
                .map(|(k, v)| format!("{k}={v}"))
                .collect::<Vec<_>>()
                .join(", ");
            println!("Severity: {parts}");
        }
        println!();

        print_general_sections(scan_url, summary);
    }

    if findings.is_empty() {
        if !mute {
            println!("Keine konkreten Findings erkannt.");
            if !dynamic {
                println!("Tipp: Versuche es mit --dynamic fuer JS- und Browser-basierte Erkennung.");
            }
        } else {
            println!("Keine konkreten Findings erkannt.");
        }
        return;
    }

    let mut grouped: BTreeMap<String, Vec<&Finding>> = BTreeMap::new();
    for f in findings {
        grouped.entry(f.category.clone()).or_default().push(f);
    }

    for (category, items) in grouped {
        if !mute {
            println!("{} ({})", category.to_uppercase().green().bold(), items.len());
        }
        for (idx, finding) in items.iter().enumerate() {
            if !mute {
                println!(
                    "  {}. {} [{} | confidence:{}]",
                    idx + 1,
                    finding.title,
                    finding.severity,
                    finding.confidence
                );
                println!("     {}", finding.description);
            } else {
                println!(
                    "{} [{}]",
                    finding.title,
                    finding.severity
                );
            }
            if finding.evidence.is_empty() {
                if !mute {
                    println!("     Evidence: (keine)");
                }
            } else {
                for ev in finding.evidence.iter().take(5) {
                    if !mute {
                        println!("     - {} ({})", ev.url, host_of(&ev.url));
                    } else {
                        println!("  - {}", ev.url);
                    }
                }
                if !mute && finding.evidence.len() > 5 {
                    println!("     - ... {} weitere", finding.evidence.len() - 5);
                }
            }
            if !mute {
                println!();
            }
        }
    }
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
                || (scan.analytics && (f.category == "tracking" || f.tech_id.contains("analytics") || f.tech_id.contains("tag-manager")))
                || (scan.prefetching && (f.category == "network" || f.tech_id.contains("prefetch")))
                || (scan.ssl && f.category == "ssl")
        })
        .collect()
}

#[tokio::main]
async fn main() -> Result<()> {
    if std::env::var("NO_COLOR").is_ok() {
        control::set_override(false);
    } else {
        control::set_override(true);
    }

    let cli = Cli::parse();

    match cli.command {
        Commands::Scan(scan) => {
            let show_progress = scan.output != OutputFormat::Json;
            if scan.verbose && scan.mute {
                anyhow::bail!("choose either --verbose or --mute, not both");
            }
            let base_url = scan
                .url
                .clone()
                .unwrap_or_else(|| "https://example.com".to_string());
            let normalized_base_url = normalize_scan_url(&base_url).unwrap_or(base_url.clone());

            let (findings, summary, display_url) = if let Some(input_file) = scan.input_file.as_deref() {
                if show_progress {
                    status("Using local input file", scan.verbose);
                }
                (
                    run_detection_on_file(&normalized_base_url, input_file)?,
                    None,
                    base_url.clone(),
                )
            } else {
                let scan_url = scan.url.as_deref().ok_or_else(|| {
                    anyhow::anyhow!("please provide a URL or use --input-file <path>")
                })?;
                let normalized_scan_url = normalize_scan_url(scan_url)?;
                if show_progress {
                    status("Checking the URL...", scan.verbose);
                    status("Loading HTML and static assets...", scan.verbose);
                }
                let (mut evidence, summary) = run_static_scan(&normalized_scan_url).await?;
                if scan.dynamic {
                    if show_progress {
                        status("Running dynamic browser analysis...", scan.verbose);
                    }
                    let mut dynamic_evidence = run_dynamic_scan(&normalized_scan_url).await?;
                    evidence.append(&mut dynamic_evidence);
                }
                (
                    detect_findings(&normalized_scan_url, &evidence),
                    Some(summary),
                    scan_url.to_string(),
                )
            };
            let findings = filter_findings_for_selected_sections(findings, &scan);

            if let Some(out_path) = scan.out.as_deref() {
                let json = serde_json::to_string_pretty(&findings)?;
                fs::write(out_path, json)?;
            }

            if scan.output == OutputFormat::Json {
                println!("{}", serde_json::to_string_pretty(&findings)?);
            } else {
                print_human_report(&display_url, scan.dynamic, summary.as_ref(), &findings, scan.mute);
            }
        }
    }

    Ok(())
}
