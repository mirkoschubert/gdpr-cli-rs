use colored::Colorize;
use crate::model::Finding;
use crate::rule_catalog::{wordpress_risk_catalog, WordpressRiskPlugin};
use crate::static_scan::ScanSummary;
use std::collections::{BTreeSet, HashMap};
use url::Url;

pub struct ReportView<'a> {
    pub scan_url: &'a str,
    pub browser_analysis_used: bool,
    pub summary: Option<&'a ScanSummary>,
    pub findings: &'a [Finding],
    pub mute: bool,
}

pub trait ReportRenderer {
    fn render(&self, view: &ReportView<'_>);
}

pub struct HumanReportRenderer;

impl HumanReportRenderer {
    const KEY_WIDTH: usize = 22;
    const VALUE_WRAP: usize = 96;

    fn host_of(input: &str) -> String {
        Url::parse(input)
            .ok()
            .and_then(|u| u.host_str().map(|h| h.to_string()))
            .unwrap_or_else(|| "-".to_string())
    }

    fn severity_summary(findings: &[Finding]) -> String {
        let mut by_severity = std::collections::BTreeMap::<String, usize>::new();
        for f in findings {
            *by_severity.entry(f.severity.clone()).or_insert(0) += 1;
        }
        by_severity
            .iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect::<Vec<_>>()
            .join(", ")
    }

    fn print_general_section(scan_url: &str, summary: Option<&ScanSummary>) {
        println!("{}", "GENERAL INFORMATION".green().bold());
        println!();

        let mut rows: Vec<(String, String)> = Vec::new();
        match summary {
            Some(s) => {
                rows.push(("Final URL".to_string(), s.final_url.clone()));
                rows.push(("Input URL".to_string(), scan_url.to_string()));
                rows.push(("Title".to_string(), s.title.as_deref().unwrap_or("-").to_string()));
                rows.push((
                    "Description".to_string(),
                    s.description.as_deref().unwrap_or("-").to_string(),
                ));
                let software = if s.generators.is_empty() {
                    "Unknown".to_string()
                } else {
                    s.generators.join(", ")
                };
                rows.push(("Software".to_string(), software));
            }
            None => {
                rows.push(("URL".to_string(), scan_url.to_string()));
                rows.push(("Title".to_string(), "N/A (input-file mode)".to_string()));
                rows.push(("Description".to_string(), "N/A (input-file mode)".to_string()));
                rows.push(("Software".to_string(), "N/A (input-file mode)".to_string()));
            }
        }

        Self::print_key_value_rows(&rows);
        println!();
    }

    fn print_ssl_section(summary: Option<&ScanSummary>) {
        println!("{}", "SSL CERTIFICATE".green().bold());
        println!();

        let mut rows: Vec<(String, String)> = Vec::new();
        match summary {
            Some(s) => {
                rows.push((
                    "HTTPS".to_string(),
                    if s.https_enabled { "Yes" } else { "No" }.to_string(),
                ));
                if let Some(ssl) = &s.ssl {
                    rows.push((
                        "Common Name".to_string(),
                        ssl.common_name.as_deref().unwrap_or("-").to_string(),
                    ));
                    rows.push((
                        "Issuer Country".to_string(),
                        ssl.issuer_country.as_deref().unwrap_or("-").to_string(),
                    ));
                    rows.push((
                        "Issuer Organization".to_string(),
                        ssl.issuer_org.as_deref().unwrap_or("-").to_string(),
                    ));
                    rows.push((
                        "Issuer CN".to_string(),
                        ssl.issuer_cn.as_deref().unwrap_or("-").to_string(),
                    ));
                    rows.push((
                        "Valid From".to_string(),
                        ssl.valid_from.as_deref().unwrap_or("-").to_string(),
                    ));
                    rows.push((
                        "Valid To".to_string(),
                        ssl.valid_to.as_deref().unwrap_or("-").to_string(),
                    ));
                    rows.push((
                        "Serial Number".to_string(),
                        ssl.serial_number.as_deref().unwrap_or("-").to_string(),
                    ));
                    rows.push((
                        "Fingerprint SHA-1".to_string(),
                        ssl.fingerprint_sha1.as_deref().unwrap_or("-").to_string(),
                    ));
                    rows.push((
                        "Fingerprint SHA-256".to_string(),
                        ssl.fingerprint_sha256.as_deref().unwrap_or("-").to_string(),
                    ));
                }
            }
            None => {
                rows.push(("HTTPS".to_string(), "N/A (input-file mode)".to_string()));
            }
        }
        Self::print_key_value_rows(&rows);
        println!();
    }

    fn wrap_text(input: &str, width: usize) -> Vec<String> {
        if width == 0 {
            return vec![input.to_string()];
        }
        let mut lines: Vec<String> = Vec::new();
        let mut current = String::new();

        for word in input.split_whitespace() {
            if current.is_empty() {
                if word.len() > width {
                    lines.push(word.to_string());
                } else {
                    current.push_str(word);
                }
                continue;
            }

            if current.len() + 1 + word.len() <= width {
                current.push(' ');
                current.push_str(word);
            } else {
                lines.push(current);
                if word.len() > width {
                    lines.push(word.to_string());
                    current = String::new();
                } else {
                    current = word.to_string();
                }
            }
        }

        if !current.is_empty() {
            lines.push(current);
        }
        if lines.is_empty() {
            lines.push(String::new());
        }
        lines
    }

    fn print_key_value_rows(rows: &[(String, String)]) {
        for (key, value) in rows {
            let wrapped = Self::wrap_text(value, Self::VALUE_WRAP);
            if let Some(first) = wrapped.first() {
                println!("  {:<width$} {}", key.yellow(), first, width = Self::KEY_WIDTH);
                for line in wrapped.iter().skip(1) {
                    println!("  {:<width$} {}", "", line, width = Self::KEY_WIDTH);
                }
            }
        }
    }

    fn print_task_section(title: &str, findings: &[&Finding]) {
        println!("{}", title.green().bold());
        println!();
        if findings.is_empty() {
            println!("  No specific signals detected.");
            println!();
            return;
        }
        for finding in findings {
            println!(
                "  - {} [{} | confidence:{}]",
                finding.title, finding.severity, finding.confidence
            );
            println!("    {}", finding.description);
        }
        println!();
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

    fn wordpress_detected(findings: &[Finding]) -> bool {
        findings.iter().any(|f| {
            f.tech_id == "wordpress"
                || f.tech_id.starts_with("wordpress-")
                || f.category == "cms"
                || f.description.contains("wp-content/plugins/")
                || f.description.contains("wp-content/themes/")
        })
    }

    fn collect_wordpress_plugin_slugs(findings: &[Finding]) -> Vec<String> {
        let mut slugs = BTreeSet::<String>::new();
        for finding in findings {
            if finding.tech_id == "wordpress-theme-plugin-details" {
                for slug in Self::parse_pipe_field(&finding.description, "Plugins: ") {
                    slugs.insert(slug);
                }
            }
            if finding.tech_id == "wordpress-risk-map-match" {
                for slug in Self::parse_pipe_field(&finding.description, "Slugs: ") {
                    slugs.insert(slug);
                }
            }
        }
        slugs.into_iter().collect()
    }

    fn print_wordpress_section(findings: &[Finding]) {
        if !Self::wordpress_detected(findings) {
            return;
        }

        println!("{}", "WORDPRESS".green().bold());
        println!();

        let slugs = Self::collect_wordpress_plugin_slugs(findings);
        if slugs.is_empty() {
            println!("  WordPress detected, but no plugin slugs could be extracted.");
            println!();
            return;
        }

        let catalog = wordpress_risk_catalog();
        let by_slug: HashMap<String, WordpressRiskPlugin> = catalog
            .plugins
            .into_iter()
            .map(|p| (p.slug.clone(), p))
            .collect();

        let mut found = 0usize;
        for (idx, slug) in slugs.iter().enumerate() {
            if let Some(plugin) = by_slug.get(slug) {
                found += 1;
                let display_name = plugin
                    .name
                    .as_deref()
                    .filter(|v| !v.is_empty())
                    .unwrap_or(slug);
                let status = plugin.gdpr_status.as_deref().unwrap_or("unknown");
                let category = plugin.category.as_deref().unwrap_or("other");
                let cookies = plugin.cookies.as_deref().unwrap_or("unknown");
                let tags = if plugin.risk_tags.is_empty() {
                    "-".to_string()
                } else {
                    plugin.risk_tags.join(", ")
                };
                let description = plugin
                    .description
                    .as_deref()
                    .filter(|v| !v.is_empty())
                    .unwrap_or("-");
                let severity_colored = match plugin.severity.as_str() {
                    "high" => plugin.severity.red().bold().to_string(),
                    "warn" => plugin.severity.yellow().bold().to_string(),
                    _ => plugin.severity.cyan().bold().to_string(),
                };
                println!(
                    "  {}. {} ({}) [{} | score:{}]",
                    idx + 1,
                    display_name.bold(),
                    slug,
                    severity_colored,
                    plugin.risk_score
                );
                println!(
                    "     {} {} | {} {} | {} {} | {} {}",
                    "Status:".yellow(),
                    status,
                    "Category:".yellow(),
                    category,
                    "Cookies:".yellow(),
                    cookies,
                    "Risk tags:".yellow(),
                    tags
                );
                for (line_idx, line) in Self::wrap_text(description, 98).iter().enumerate() {
                    if line_idx == 0 {
                        println!("     {}", line);
                    } else {
                        println!("     {}", line);
                    }
                }
            } else {
                println!(
                    "  {}. {} [{}]",
                    idx + 1,
                    slug,
                    "unmapped".dimmed()
                );
                println!("     {}", "No risk-map entry found for this plugin slug.".dimmed());
            }
            println!();
        }

        println!(
            "  {} {}/{}",
            "Matched plugins in risk map:".yellow(),
            found,
            slugs.len()
        );
        println!();
    }
}

impl ReportRenderer for HumanReportRenderer {
    fn render(&self, view: &ReportView<'_>) {
        if !view.mute {
            println!("{}", "SCAN REPORT".green().bold());
            println!();
            println!("Target: {}", view.scan_url);
            println!(
                "Browser analysis: {}",
                if view.browser_analysis_used { "on" } else { "off" }
            );
            println!("Findings: {}", view.findings.len());
            let severity_summary = Self::severity_summary(view.findings);
            if !severity_summary.is_empty() {
                println!("Severity: {severity_summary}");
            }
            println!();
            Self::print_general_section(view.scan_url, view.summary);
            Self::print_ssl_section(view.summary);

            let analytics_findings = view
                .findings
                .iter()
                .filter(|f| {
                    f.category == "analytics"
                        || f.category == "tracking"
                        || f.tech_id.contains("analytics")
                        || f.tech_id.contains("tag-manager")
                        || f.tech_id.contains("matomo")
                })
                .collect::<Vec<_>>();
            let font_findings = view
                .findings
                .iter()
                .filter(|f| f.category == "fonts")
                .collect::<Vec<_>>();
            let prefetch_findings = view
                .findings
                .iter()
                .filter(|f| f.category == "prefetching" || f.tech_id.contains("prefetch"))
                .collect::<Vec<_>>();
            Self::print_task_section("ANALYTICS", &analytics_findings);
            Self::print_task_section("FONTS", &font_findings);
            Self::print_task_section("PREFETCHING", &prefetch_findings);
            Self::print_wordpress_section(view.findings);
        }

        if view.findings.is_empty() {
            println!("No concrete findings detected.");
            return;
        }

        let mut grouped = std::collections::BTreeMap::<String, Vec<&Finding>>::new();
        for finding in view.findings {
            grouped
                .entry(finding.category.clone())
                .or_default()
                .push(finding);
        }

        for (category, items) in grouped {
            if category == "analytics"
                || category == "prefetching"
                || category == "fonts"
                || category == "tracking"
                || category == "cms"
            {
                continue;
            }
            if !view.mute {
                println!("{} ({})", category.to_uppercase().green().bold(), items.len());
                println!();
            }
            for (idx, finding) in items.iter().enumerate() {
                if !view.mute {
                    println!(
                        "  {}. {} [{} | confidence:{}]",
                        idx + 1,
                        finding.title,
                        finding.severity,
                        finding.confidence
                    );
                    println!("     {}", finding.description);
                } else {
                    println!("{} [{}]", finding.title, finding.severity);
                }

                if finding.evidence.is_empty() {
                    if !view.mute {
                        println!("     Evidence: (none)");
                    }
                } else {
                    for ev in finding.evidence.iter().take(5) {
                        if !view.mute {
                            println!("     - {} ({})", ev.url, Self::host_of(&ev.url));
                        } else {
                            println!("  - {}", ev.url);
                        }
                    }
                    if !view.mute && finding.evidence.len() > 5 {
                        println!("     - ... {} more", finding.evidence.len() - 5);
                    }
                }
                if !view.mute {
                    println!();
                }
            }
        }
    }
}

