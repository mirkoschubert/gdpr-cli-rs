mod cli;
mod detectors;
mod dynamic_scan;
mod model;
mod static_scan;

use anyhow::Result;
use clap::Parser;
use cli::{Cli, Commands, OutputFormat};
use detectors::detect_findings;
use dynamic_scan::run_dynamic_scan;
use static_scan::run_static_scan;

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();

    match cli.command {
        Commands::Scan(scan) => {
            let mut evidence = run_static_scan(&scan.url).await?;
            if scan.dynamic {
                let mut dynamic_evidence = run_dynamic_scan(&scan.url)?;
                evidence.append(&mut dynamic_evidence);
            }
            let findings = detect_findings(&scan.url, &evidence);

            if scan.output == OutputFormat::Json {
                println!("{}", serde_json::to_string_pretty(&findings)?);
            } else {
                for finding in findings {
                    println!("[{}] {}", finding.category, finding.title);
                    println!("  {}", finding.description);
                    if let Some(first) = finding.evidence.first() {
                        println!("  Evidence: {}", first.url);
                    }
                    println!();
                }
            }
        }
    }

    Ok(())
}
