use colored::Colorize;
use crate::checks::types::WordpressPluginRiskMatch;
use crate::model::Finding;
use crate::report::model::ReportModel;
use crate::static_scan::ScanSummary;
use url::Url;

pub struct ReportView<'a> {
    pub report: &'a ReportModel,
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
    fn print_wordpress_plugin(idx: usize, plugin: &WordpressPluginRiskMatch) {
        let severity_colored = match plugin.severity.as_str() {
            "high" => plugin.severity.red().bold().to_string(),
            "warn" => plugin.severity.yellow().bold().to_string(),
            _ => plugin.severity.cyan().bold().to_string(),
        };
        let name = plugin
            .name
            .as_deref()
            .filter(|v| !v.is_empty())
            .unwrap_or(&plugin.slug);
        let status = plugin.gdpr_status.as_deref().unwrap_or("unknown");
        let category = plugin.category.as_deref().unwrap_or("other");
        let cookies = plugin.cookies.as_deref().unwrap_or("unknown");
        let tags = if plugin.risk_tags.is_empty() {
            "-".to_string()
        } else {
            plugin.risk_tags.join(", ")
        };
        println!(
            "  {}. {} ({}) [{} | score:{}]",
            idx + 1,
            name.bold(),
            plugin.slug,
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
        let description = plugin
            .description
            .as_deref()
            .filter(|v| !v.is_empty())
            .unwrap_or("-");
        for line in Self::wrap_text(description, 98) {
            println!("     {}", line);
        }
    }

    fn print_wordpress_section(view: &ReportView<'_>) {
        let wp = &view.report.checks.wordpress;
        if !wp.wordpress_detected {
            return;
        }

        println!("{}", "WORDPRESS".green().bold());
        println!();

        if wp.plugin_slugs.is_empty() {
            println!("  WordPress detected, but no plugin slugs could be extracted.");
            println!();
            return;
        }

        for (idx, plugin) in wp.matched_plugins.iter().enumerate() {
            Self::print_wordpress_plugin(idx, plugin);
            println!();
        }

        let mut offset = wp.matched_plugins.len();
        for slug in &wp.unmapped_plugin_slugs {
            println!("  {}. {} [{}]", offset + 1, slug, "unmapped".dimmed());
            println!("     {}", "No risk-map entry found for this plugin slug.".dimmed());
            println!();
            offset += 1;
        }

        println!(
            "  {} {}/{}",
            "Matched plugins in risk map:".yellow(),
            wp.matched_plugins.len(),
            wp.plugin_slugs.len()
        );
        println!();
    }
}

impl ReportRenderer for HumanReportRenderer {
    fn render(&self, view: &ReportView<'_>) {
        let findings = &view.report.findings;
        if !view.mute {
            println!("{}", "SCAN REPORT".green().bold());
            println!();
            println!("Target: {}", view.report.scan.input_url);
            println!(
                "Browser analysis: {}",
                if view.report.scan.browser_analysis_used {
                    "on"
                } else {
                    "off"
                }
            );
            println!("Findings: {}", findings.len());
            let severity_summary = Self::severity_summary(findings);
            if !severity_summary.is_empty() {
                println!("Severity: {severity_summary}");
            }
            println!();
            Self::print_general_section(&view.report.scan.input_url, view.report.page.as_ref());
            Self::print_ssl_section(view.report.page.as_ref());

            let analytics_findings = findings
                .iter()
                .filter(|f| {
                    f.category == "analytics"
                        || f.category == "tracking"
                        || f.tech_id.contains("analytics")
                        || f.tech_id.contains("tag-manager")
                        || f.tech_id.contains("matomo")
                })
                .collect::<Vec<_>>();
            let font_findings = findings
                .iter()
                .filter(|f| f.category == "fonts")
                .collect::<Vec<_>>();
            let prefetch_findings = findings
                .iter()
                .filter(|f| f.category == "prefetching" || f.tech_id.contains("prefetch"))
                .collect::<Vec<_>>();
            Self::print_task_section("ANALYTICS", &analytics_findings);
            Self::print_task_section("FONTS", &font_findings);
            Self::print_task_section("PREFETCHING", &prefetch_findings);
            Self::print_wordpress_section(view);
        }

        if findings.is_empty() {
            println!("No concrete findings detected.");
            return;
        }

        let mut grouped = std::collections::BTreeMap::<String, Vec<&Finding>>::new();
        for finding in findings {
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

