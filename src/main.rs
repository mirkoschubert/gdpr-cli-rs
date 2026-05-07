use anyhow::Result;
use clap::Parser;
use gdpr_cli_rs::cli::{Cli, Commands, OutputFormat};
use gdpr_cli_rs::detectors::detect_findings;
use gdpr_cli_rs::dynamic_scan::run_dynamic_scan;
use gdpr_cli_rs::model::Finding;
use gdpr_cli_rs::run_detection_on_file;
use gdpr_cli_rs::static_scan::run_static_scan;
use std::collections::BTreeMap;
use std::fs;
use url::Url;

fn host_of(input: &str) -> String {
    Url::parse(input)
        .ok()
        .and_then(|u| u.host_str().map(|h| h.to_string()))
        .unwrap_or_else(|| "-".to_string())
}

fn print_human_report(scan_url: &str, dynamic: bool, findings: &[Finding]) {
    let mut severity_counts: BTreeMap<String, usize> = BTreeMap::new();
    for f in findings {
        *severity_counts.entry(f.severity.clone()).or_insert(0) += 1;
    }

    println!("SCAN REPORT");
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

    if findings.is_empty() {
        println!("Keine konkreten Findings erkannt.");
        if !dynamic {
            println!("Tipp: Versuche es mit --dynamic fuer JS- und Browser-basierte Erkennung.");
        }
        return;
    }

    let mut grouped: BTreeMap<String, Vec<&Finding>> = BTreeMap::new();
    for f in findings {
        grouped.entry(f.category.clone()).or_default().push(f);
    }

    for (category, items) in grouped {
        println!("{} ({})", category.to_uppercase(), items.len());
        for (idx, finding) in items.iter().enumerate() {
            println!(
                "  {}. {} [{} | confidence:{}]",
                idx + 1,
                finding.title,
                finding.severity,
                finding.confidence
            );
            println!("     {}", finding.description);
            if finding.evidence.is_empty() {
                println!("     Evidence: (keine)");
            } else {
                for ev in finding.evidence.iter().take(5) {
                    println!("     - {} ({})", ev.url, host_of(&ev.url));
                }
                if finding.evidence.len() > 5 {
                    println!("     - ... {} weitere", finding.evidence.len() - 5);
                }
            }
            println!();
        }
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();

    match cli.command {
        Commands::Scan(scan) => {
            let base_url = scan
                .url
                .clone()
                .unwrap_or_else(|| "https://example.com".to_string());

            let findings = if let Some(input_file) = scan.input_file.as_deref() {
                run_detection_on_file(&base_url, input_file)?
            } else {
                let scan_url = scan.url.as_deref().ok_or_else(|| {
                    anyhow::anyhow!("please provide a URL or use --input-file <path>")
                })?;
                let mut evidence = run_static_scan(scan_url).await?;
                if scan.dynamic {
                    let mut dynamic_evidence = run_dynamic_scan(scan_url).await?;
                    evidence.append(&mut dynamic_evidence);
                }
                detect_findings(scan_url, &evidence)
            };

            if let Some(out_path) = scan.out.as_deref() {
                let json = serde_json::to_string_pretty(&findings)?;
                fs::write(out_path, json)?;
            }

            if scan.output == OutputFormat::Json {
                println!("{}", serde_json::to_string_pretty(&findings)?);
            } else {
                let display_url = scan
                    .url
                    .as_deref()
                    .unwrap_or("input-file");
                print_human_report(display_url, scan.dynamic, &findings);
            }
        }
    }

    Ok(())
}
