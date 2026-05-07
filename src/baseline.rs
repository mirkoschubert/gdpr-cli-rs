use anyhow::{Context, Result};
use serde::Serialize;
use std::collections::{BTreeMap, HashSet};
use std::fs;

use crate::pipeline::run_pipeline;

#[derive(Serialize)]
pub struct BaselineSiteResult {
    pub site: String,
    pub expected: Vec<String>,
    pub detected: Vec<String>,
    pub missed: Vec<String>,
    pub extras: Vec<String>,
}

#[derive(Serialize)]
pub struct BaselineReport {
    pub websites_file: String,
    pub examples_file: String,
    pub sites_total: usize,
    pub matched_total: usize,
    pub missed_total: usize,
    pub results: Vec<BaselineSiteResult>,
}

fn parse_expected(examples_md: &str) -> BTreeMap<String, Vec<String>> {
    let mut out = BTreeMap::new();
    for line in examples_md.lines() {
        let line = line.trim();
        if !line.starts_with("* ") {
            continue;
        }
        if let (Some(lp), Some(rp)) = (line.find('('), line.rfind(')')) {
            let site = line[2..lp].trim().to_string();
            let items = line[lp + 1..rp]
                .split(',')
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| !s.is_empty())
                .collect::<Vec<_>>();
            out.insert(site, items);
        }
    }
    out
}

pub async fn run_baseline(websites_path: &str, examples_path: &str) -> Result<BaselineReport> {
    let websites_body = fs::read_to_string(websites_path)
        .with_context(|| format!("failed to read websites file: {websites_path}"))?;
    let examples_body = fs::read_to_string(examples_path)
        .with_context(|| format!("failed to read examples file: {examples_path}"))?;
    let expected_map = parse_expected(&examples_body);

    let sites = websites_body
        .lines()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string())
        .collect::<Vec<_>>();

    let mut results = Vec::new();
    let mut matched_total = 0usize;
    let mut missed_total = 0usize;

    for site in &sites {
        let pipeline = run_pipeline(site, None, true).await?;
        let findings = pipeline.findings;
        let detected = findings
            .iter()
            .map(|f| f.title.to_ascii_lowercase())
            .collect::<Vec<_>>();
        let detected_set = detected.iter().cloned().collect::<HashSet<_>>();

        let expected = expected_map
            .get(site)
            .cloned()
            .unwrap_or_default();

        let mut matched = 0usize;
        let mut missed = Vec::new();
        for exp in &expected {
            let hit = detected_set.iter().any(|d| d.contains(exp) || exp.contains(d));
            if hit {
                matched += 1;
            } else {
                missed.push(exp.clone());
            }
        }

        matched_total += matched;
        missed_total += missed.len();

        let expected_set = expected.iter().cloned().collect::<HashSet<_>>();
        let extras = detected_set
            .iter()
            .filter(|d| !expected_set.iter().any(|e| d.contains(e) || e.contains(*d)))
            .cloned()
            .collect::<Vec<_>>();

        results.push(BaselineSiteResult {
            site: site.clone(),
            expected,
            detected,
            missed,
            extras,
        });
    }

    Ok(BaselineReport {
        websites_file: websites_path.to_string(),
        examples_file: examples_path.to_string(),
        sites_total: sites.len(),
        matched_total,
        missed_total,
        results,
    })
}
