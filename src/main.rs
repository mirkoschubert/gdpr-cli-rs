use anyhow::Result;
use clap::Parser;
use gdpr_cli_rs::cli::{Cli, Commands, OutputFormat};
use gdpr_cli_rs::detectors::detect_findings;
use gdpr_cli_rs::dynamic_scan::run_dynamic_scan;
use gdpr_cli_rs::run_detection_on_file;
use gdpr_cli_rs::static_scan::run_static_scan;
use std::fs;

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
                if findings.is_empty() {
                    println!("Keine konkreten Findings erkannt.");
                    if !scan.dynamic {
                        println!("Tipp: Versuche es mit --dynamic fuer JS- und Browser-basierte Erkennung.");
                    }
                    return Ok(());
                }

                for finding in findings {
                    println!(
                        "[{}|{}] {}",
                        finding.category, finding.severity, finding.title
                    );
                    println!("  {}", finding.description);
                    if finding.evidence.is_empty() {
                        println!("  Evidence: (keine)");
                    } else {
                        for ev in finding.evidence.iter().take(3) {
                            println!("  Evidence: {}", ev.url);
                        }
                        if finding.evidence.len() > 3 {
                            println!("  ... {} weitere Evidence-Eintraege", finding.evidence.len() - 3);
                        }
                    }
                    println!();
                }
            }
        }
    }

    Ok(())
}
