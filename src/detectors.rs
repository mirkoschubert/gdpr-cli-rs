use crate::model::{Evidence, Finding};
use crate::rule_catalog::{
    evaluate_weighted_rule, known_host_rules, weighted_rules, wordpress_risk_catalog,
};
use regex::Regex;
use std::collections::{HashMap, HashSet};
use url::Url;

fn hosts_match(url: &str, hosts: &[&str]) -> bool {
    hosts.iter().any(|h| url.contains(h))
}

fn hostname(input: &str) -> Option<String> {
    Url::parse(input)
        .ok()
        .and_then(|u| u.host_str().map(|h| h.to_string()))
}

fn is_external_to_base(host: &str, base_host: &str) -> bool {
    host != base_host && !host.ends_with(&format!(".{base_host}"))
}

fn looks_like_tracking_host(host: &str) -> bool {
    let host = host.to_ascii_lowercase();
    let keywords = [
        "analytics",
        "tracking",
        "tracker",
        "pixel",
        "tagmanager",
        "adservice",
        "doubleclick",
        "adserver",
        "ads.",
        "matomo",
        "hotjar",
    ];
    keywords.iter().any(|k| host.contains(k))
}

fn has_dynamic_evidence(finding: &Finding) -> bool {
    finding
        .evidence
        .iter()
        .any(|e| e.kind.starts_with("dynamic_"))
}

fn has_static_evidence(finding: &Finding) -> bool {
    finding
        .evidence
        .iter()
        .any(|e| !e.kind.starts_with("dynamic_"))
}

fn merged_confidence(existing: &str, has_static: bool, has_dynamic: bool) -> String {
    if has_static && has_dynamic {
        return "high".to_string();
    }
    match existing {
        "high" => "high".to_string(),
        "medium" => "medium".to_string(),
        _ => "low".to_string(),
    }
}

fn merge_findings(mut findings: Vec<Finding>) -> Vec<Finding> {
    let mut merged: HashMap<String, Finding> = HashMap::new();

    for finding in findings.drain(..) {
        if let Some(existing) = merged.get_mut(&finding.tech_id) {
            existing.evidence.extend(finding.evidence);
            let static_seen = has_static_evidence(existing);
            let dynamic_seen = has_dynamic_evidence(existing);
            existing.confidence = merged_confidence(&existing.confidence, static_seen, dynamic_seen);
            continue;
        }

        let mut fresh = finding;
        let static_seen = has_static_evidence(&fresh);
        let dynamic_seen = has_dynamic_evidence(&fresh);
        fresh.confidence = merged_confidence(&fresh.confidence, static_seen, dynamic_seen);
        merged.insert(fresh.tech_id.clone(), fresh);
    }

    merged.into_values().collect()
}

pub fn detect_findings(base_url: &str, evidence: &[Evidence]) -> Vec<Finding> {
    let mut findings = Vec::new();
    let base_host = Url::parse(base_url)
        .ok()
        .and_then(|u| u.host_str().map(|h| h.to_string()))
        .unwrap_or_default();
    let joined_code = evidence
        .iter()
        .filter_map(|e| e.content.as_deref())
        .collect::<Vec<_>>()
        .join("\n");
    let joined_code_lower = joined_code.to_ascii_lowercase();

    let analytics_hits: Vec<Evidence> = evidence
        .iter()
        .filter(|e| {
            hosts_match(
                &e.url,
                &[
                    "google-analytics.com",
                    "googletagmanager.com",
                    "stats.wp.com",
                    "matomo",
                    "piwik",
                ],
            )
        })
        .cloned()
        .collect();
    let analytics_detected = !analytics_hits.is_empty();
    if analytics_detected {
        findings.push(Finding {
            tech_id: "analytics".to_string(),
            category: "tracking".to_string(),
            severity: "high".to_string(),
            title: "Analytics/Tracking detected".to_string(),
            description: "External analytics or tracking endpoints were detected.".to_string(),
            confidence: "medium".to_string(),
            evidence: analytics_hits,
        });
    }

    let cmp_hits: Vec<Evidence> = evidence
        .iter()
        .filter(|e| {
            hosts_match(
                &e.url.to_ascii_lowercase(),
                &[
                    "cookiebot",
                    "onetrust",
                    "complianz",
                    "borlabs",
                    "consentmanager",
                    "didomi",
                ],
            ) || e.url.to_ascii_lowercase().contains("cookie")
        })
        .cloned()
        .collect();
    let cmp_code_hit = joined_code_lower.contains("cookieconsent")
        || joined_code_lower.contains("consent banner")
        || joined_code_lower.contains("onetrust")
        || joined_code_lower.contains("borlabs");
    let cmp_detected = !cmp_hits.is_empty() || cmp_code_hit;
    if cmp_detected {
        findings.push(Finding {
            tech_id: "cmp-detected".to_string(),
            category: "consent".to_string(),
            severity: "info".to_string(),
            title: "Consent management signals detected".to_string(),
            description: "Signals for a cookie/consent management system were detected."
                .to_string(),
            confidence: "medium".to_string(),
            evidence: if cmp_hits.is_empty() {
                evidence
                    .iter()
                    .filter(|e| e.kind.contains("script"))
                    .take(2)
                    .cloned()
                    .collect()
            } else {
                cmp_hits
            },
        });
    }

    let analytics_code_match =
        joined_code.contains("google-analytics.com/analytics.js")
            || joined_code.contains("googletagmanager.com/gtag")
            || joined_code.contains("gtag('config'")
            || joined_code.contains("_paq.push");
    if analytics_code_match {
        findings.push(Finding {
            tech_id: "analytics-code-signature".to_string(),
            category: "tracking".to_string(),
            severity: "high".to_string(),
            title: "Analytics code signature detected".to_string(),
            description: "Inline or external scripts contain known analytics signatures."
                .to_string(),
            confidence: "high".to_string(),
            evidence: evidence
                .iter()
                .filter(|e| e.kind.contains("script") || e.kind == "script_body")
                .take(3)
                .cloned()
                .collect(),
        });
    }

    let gtm_id_re = Regex::new(r"GTM-[A-Z0-9]+").expect("valid gtm regex");
    let ga_id_re =
        Regex::new(r"(UA-\d+-\d+|G-[A-Z0-9]*\d[A-Z0-9]*)").expect("valid ga regex");
    let matomo_site_re =
        Regex::new(r#"setSiteId\(['"]?(\d+)['"]?\)"#).expect("valid matomo regex");

    let mut gtm_ids = gtm_id_re
        .find_iter(&joined_code)
        .map(|m| m.as_str().to_string())
        .collect::<HashSet<_>>();
    let mut ga_ids = ga_id_re
        .find_iter(&joined_code)
        .map(|m| m.as_str().to_string())
        .collect::<HashSet<_>>();
    let mut matomo_site_ids = matomo_site_re
        .captures_iter(&joined_code)
        .filter_map(|cap| cap.get(1).map(|m| m.as_str().to_string()))
        .collect::<HashSet<_>>();

    for ev in evidence {
        for m in gtm_id_re.find_iter(&ev.url) {
            gtm_ids.insert(m.as_str().to_string());
        }
        for m in ga_id_re.find_iter(&ev.url) {
            ga_ids.insert(m.as_str().to_string());
        }
    }

    let anonymize_ip = joined_code_lower.contains("anonymize_ip")
        || joined_code_lower.contains("anonymizeip");
    let force_ssl = joined_code_lower.contains("forcessl")
        || joined_code_lower.contains("force_ssl");

    if !gtm_ids.is_empty() || !ga_ids.is_empty() || !matomo_site_ids.is_empty() || anonymize_ip || force_ssl {
        let mut details = Vec::new();
        if !ga_ids.is_empty() {
            let mut sorted = ga_ids.drain().collect::<Vec<_>>();
            sorted.sort();
            details.push(format!("GA IDs: {}", sorted.join(", ")));
        }
        if !gtm_ids.is_empty() {
            let mut sorted = gtm_ids.drain().collect::<Vec<_>>();
            sorted.sort();
            details.push(format!("GTM IDs: {}", sorted.join(", ")));
        }
        if !matomo_site_ids.is_empty() {
            let mut sorted = matomo_site_ids.drain().collect::<Vec<_>>();
            sorted.sort();
            details.push(format!("Matomo site IDs: {}", sorted.join(", ")));
        }
        details.push(format!(
            "anonymize_ip: {}",
            if anonymize_ip { "detected" } else { "not detected" }
        ));
        details.push(format!(
            "force_ssl: {}",
            if force_ssl { "detected" } else { "not detected" }
        ));

        findings.push(Finding {
            tech_id: "analytics-config-details".to_string(),
            category: "analytics".to_string(),
            severity: "info".to_string(),
            title: "Analytics configuration details".to_string(),
            description: details.join(" | "),
            confidence: "medium".to_string(),
            evidence: evidence
                .iter()
                .filter(|e| e.kind.contains("script") || e.kind == "script_body")
                .take(4)
                .cloned()
                .collect(),
        });
    }

    let fingerprinting_terms = [
        "canvas.todataurl",
        "getcontext('webgl",
        "getcontext(\"webgl",
        "audiocontext",
        "offlineaudiocontext",
        "navigator.plugins",
        "devicememory",
        "fingerprintjs",
    ];
    let has_fingerprinting_signal = fingerprinting_terms
        .iter()
        .any(|term| joined_code_lower.contains(term));
    if has_fingerprinting_signal {
        findings.push(Finding {
            tech_id: "fingerprinting-signal".to_string(),
            category: "tracking".to_string(),
            severity: "high".to_string(),
            title: "Fingerprinting signals detected".to_string(),
            description:
                "JavaScript APIs/patterns were detected that can indicate browser fingerprinting."
                    .to_string(),
            confidence: "medium".to_string(),
            evidence: evidence
                .iter()
                .filter(|e| e.kind.contains("script"))
                .take(3)
                .cloned()
                .collect(),
        });
    }

    let fonts_hits: Vec<Evidence> = evidence
        .iter()
        .filter(|e| hosts_match(&e.url, &["fonts.googleapis.com", "fonts.gstatic.com", "typekit"]))
        .cloned()
        .collect();
    if !fonts_hits.is_empty() {
        findings.push(Finding {
            tech_id: "webfonts".to_string(),
            category: "fonts".to_string(),
            severity: "warn".to_string(),
            title: "External web fonts detected".to_string(),
            description: "At least one external font source was detected.".to_string(),
            confidence: "high".to_string(),
            evidence: fonts_hits,
        });
    }

    let font_family_re =
        Regex::new(r#"font-family\s*:\s*['"]?([^;'"\n]+)"#).expect("valid font-family regex");
    let font_style_re = Regex::new(r"font-style\s*:\s*([a-zA-Z-]+)").expect("valid font-style regex");
    let font_weight_re =
        Regex::new(r"font-weight\s*:\s*([a-zA-Z0-9-]+)").expect("valid font-weight regex");

    let css_blob = evidence
        .iter()
        .filter(|e| e.kind == "stylesheet_body" || e.kind == "inline_style")
        .filter_map(|e| e.content.as_deref())
        .collect::<Vec<_>>()
        .join("\n");

    let family_token_re = Regex::new(r"^[A-Za-z0-9 _-]{2,40}$").expect("valid font token regex");
    let mut families = HashSet::new();
    for cap in font_family_re.captures_iter(&css_blob) {
        let raw = cap
            .get(1)
            .map(|m| m.as_str())
            .unwrap_or_default();
        for token in raw.split(',') {
            let cleaned = token.trim().trim_matches('\'').trim_matches('"').to_string();
            if cleaned.is_empty() {
                continue;
            }
            let cleaned_lower = cleaned.to_ascii_lowercase();
            if matches!(
                cleaned_lower.as_str(),
                "serif" | "sans-serif" | "monospace" | "inherit" | "system-ui"
            ) {
                continue;
            }
            if family_token_re.is_match(&cleaned) {
                families.insert(cleaned);
            }
        }
    }
    let mut styles = font_style_re
        .captures_iter(&css_blob)
        .filter_map(|cap| cap.get(1).map(|m| m.as_str().trim().to_string()))
        .collect::<HashSet<_>>();
    let mut weights = font_weight_re
        .captures_iter(&css_blob)
        .filter_map(|cap| cap.get(1).map(|m| m.as_str().trim().to_string()))
        .collect::<HashSet<_>>();

    if !families.is_empty() || !styles.is_empty() || !weights.is_empty() {
        let mut family_list = families.drain().collect::<Vec<_>>();
        family_list.sort();
        let mut style_list = styles.drain().collect::<Vec<_>>();
        style_list.sort();
        let mut weight_list = weights.drain().collect::<Vec<_>>();
        weight_list.sort();

        if family_list.len() > 10 {
            family_list.truncate(10);
        }
        if style_list.len() > 8 {
            style_list.truncate(8);
        }
        if weight_list.len() > 8 {
            weight_list.truncate(8);
        }

        findings.push(Finding {
            tech_id: "font-family-style-details".to_string(),
            category: "fonts".to_string(),
            severity: "info".to_string(),
            title: "Font family/style details".to_string(),
            description: format!(
                "Families: {} | Styles: {} | Weights: {}",
                if family_list.is_empty() {
                    "-".to_string()
                } else {
                    family_list.join(", ")
                },
                if style_list.is_empty() {
                    "-".to_string()
                } else {
                    style_list.join(", ")
                },
                if weight_list.is_empty() {
                    "-".to_string()
                } else {
                    weight_list.join(", ")
                }
            ),
            confidence: "medium".to_string(),
            evidence: evidence
                .iter()
                .filter(|e| e.kind == "stylesheet_body" || e.kind == "inline_style")
                .take(4)
                .cloned()
                .collect(),
        });
    }

    let prefetch_hits: Vec<Evidence> = evidence
        .iter()
        .filter(|e| e.kind == "dns_prefetch" || e.kind == "preconnect" || e.kind == "prefetch")
        .cloned()
        .collect();
    if !prefetch_hits.is_empty() {
        findings.push(Finding {
            tech_id: "prefetch-hints".to_string(),
            category: "prefetching".to_string(),
            severity: "info".to_string(),
            title: "DNS prefetch/preconnect hints detected".to_string(),
            description: "The page declares DNS prefetch, preconnect, or prefetch hints to external origins. Verify whether these early connections are necessary before consent.".to_string(),
            confidence: "medium".to_string(),
            evidence: prefetch_hits,
        });
    }

    let wp_hits: Vec<Evidence> = evidence
        .iter()
        .filter(|e| {
            e.url.contains("wp-content")
                || e.url.contains("wp-includes")
                || e.url.contains("generator:WordPress")
        })
        .cloned()
        .collect();
    if !wp_hits.is_empty() {
        findings.push(Finding {
            tech_id: "wordpress".to_string(),
            category: "cms".to_string(),
            severity: "info".to_string(),
            title: "WordPress indicators detected".to_string(),
            description: "The page shows indicators of WordPress or WP assets.".to_string(),
            confidence: "medium".to_string(),
            evidence: wp_hits,
        });
    }

    let wp_theme_re = Regex::new(r"/wp-content/themes/([^/]+)/").expect("valid wp theme regex");
    let wp_plugin_re = Regex::new(r"/wp-content/plugins/([^/]+)/").expect("valid wp plugin regex");
    let mut themes = HashSet::new();
    let mut plugins = HashSet::new();
    for ev in evidence {
        if let Some(c) = wp_theme_re.captures(&ev.url).and_then(|cap| cap.get(1)) {
            themes.insert(c.as_str().to_string());
        }
        if let Some(c) = wp_plugin_re.captures(&ev.url).and_then(|cap| cap.get(1)) {
            plugins.insert(c.as_str().to_string());
        }
    }
    if !themes.is_empty() || !plugins.is_empty() {
        let mut theme_list = themes.into_iter().collect::<Vec<_>>();
        let mut plugin_list = plugins.into_iter().collect::<Vec<_>>();
        theme_list.sort();
        plugin_list.sort();
        findings.push(Finding {
            tech_id: "wordpress-theme-plugin-details".to_string(),
            category: "cms".to_string(),
            severity: "info".to_string(),
            title: "WordPress theme/plugin paths detected".to_string(),
            description: format!(
                "Themes: {} | Plugins: {}",
                if theme_list.is_empty() { "-".to_string() } else { theme_list.join(", ") },
                if plugin_list.is_empty() { "-".to_string() } else { plugin_list.join(", ") }
            ),
            confidence: "medium".to_string(),
            evidence: evidence
                .iter()
                .filter(|e| e.url.contains("/wp-content/themes/") || e.url.contains("/wp-content/plugins/"))
                .take(8)
                .cloned()
                .collect(),
        });
    }

    let mut matched_wp_risks = Vec::new();
    for plugin in &wordpress_risk_catalog().plugins {
        let slug = format!("/{}/", plugin.slug);
        let matched = evidence.iter().any(|e| {
            e.url.contains("/wp-content/plugins/") && e.url.contains(&slug)
        });
        if matched {
            matched_wp_risks.push(plugin.clone());
        }
    }
    if !matched_wp_risks.is_empty() {
        let mut risk_tags = HashSet::new();
        let mut severities = HashSet::new();
        let mut names = Vec::new();
        let mut statuses = HashSet::new();
        let mut categories = HashSet::new();
        let mut cookies = HashSet::new();
        let mut score_total: u32 = 0;
        let mut slugs = Vec::new();
        for item in &matched_wp_risks {
            slugs.push(item.slug.clone());
            if let Some(name) = item.name.as_ref() {
                if !name.is_empty() {
                    names.push(name.clone());
                }
            }
            severities.insert(item.severity.clone());
            if let Some(status) = item.gdpr_status.as_ref() {
                if !status.is_empty() {
                    statuses.insert(status.clone());
                }
            }
            if let Some(category) = item.category.as_ref() {
                if !category.is_empty() {
                    categories.insert(category.clone());
                }
            }
            if let Some(cookie) = item.cookies.as_ref() {
                if !cookie.is_empty() {
                    cookies.insert(cookie.clone());
                }
            }
            score_total += item.risk_score;
            for tag in &item.risk_tags {
                risk_tags.insert(tag.clone());
            }
        }
        let severity = if severities.contains("high") {
            "high"
        } else if severities.contains("warn") {
            "warn"
        } else {
            "info"
        };
        let mut tag_list = risk_tags.into_iter().collect::<Vec<_>>();
        let mut name_list = names;
        let mut status_list = statuses.into_iter().collect::<Vec<_>>();
        let mut category_list = categories.into_iter().collect::<Vec<_>>();
        let mut cookie_list = cookies.into_iter().collect::<Vec<_>>();
        tag_list.sort();
        name_list.sort();
        status_list.sort();
        category_list.sort();
        cookie_list.sort();
        slugs.sort();
        let avg_score = if matched_wp_risks.is_empty() {
            0
        } else {
            score_total / (matched_wp_risks.len() as u32)
        };
        findings.push(Finding {
            tech_id: "wordpress-risk-map-match".to_string(),
            category: "cms".to_string(),
            severity: severity.to_string(),
            title: "WordPress plugin risk map matches".to_string(),
            description: format!(
                "Plugins: {} | Slugs: {} | Status: {} | Categories: {} | Cookies: {} | Avg score: {} | Risk tags: {}",
                if name_list.is_empty() { "-".to_string() } else { name_list.join(", ") },
                slugs.join(", "),
                if status_list.is_empty() { "-".to_string() } else { status_list.join(", ") },
                if category_list.is_empty() { "-".to_string() } else { category_list.join(", ") },
                if cookie_list.is_empty() { "-".to_string() } else { cookie_list.join(", ") },
                avg_score,
                tag_list.join(", ")
            ),
            confidence: "medium".to_string(),
            evidence: evidence
                .iter()
                .filter(|e| {
                    e.url.contains("/wp-content/plugins/")
                        && slugs.iter().any(|slug| e.url.contains(&format!("/{slug}/")))
                })
                .take(10)
                .cloned()
                .collect(),
        });
    }

    if !base_host.is_empty() {
        let mut seen_hosts: HashSet<String> = HashSet::new();
        let third_party_hits: Vec<Evidence> = evidence
            .iter()
            .filter_map(|ev| {
                let host = hostname(&ev.url)?;
                if is_external_to_base(&host, &base_host) && seen_hosts.insert(host) {
                    Some(ev.clone())
                } else {
                    None
                }
            })
            .take(10)
            .collect();

        if !third_party_hits.is_empty() {
            findings.push(Finding {
                tech_id: "third-party-requests".to_string(),
                category: "network".to_string(),
                severity: "warn".to_string(),
                title: "External third-party requests detected".to_string(),
                description: "The page loads resources from external hosts that may be privacy-relevant."
                    .to_string(),
                confidence: "medium".to_string(),
                evidence: third_party_hits,
            });
        }

        let mut seen_tracking_hosts: HashSet<String> = HashSet::new();
        let tracking_like_hits: Vec<Evidence> = evidence
            .iter()
            .filter_map(|ev| {
                let host = hostname(&ev.url)?;
                if is_external_to_base(&host, &base_host)
                    && looks_like_tracking_host(&host)
                    && seen_tracking_hosts.insert(host)
                {
                    Some(ev.clone())
                } else {
                    None
                }
            })
            .take(10)
            .collect();

        if !tracking_like_hits.is_empty() {
            findings.push(Finding {
                tech_id: "tracking-like-hosts".to_string(),
                category: "tracking".to_string(),
                severity: "warn".to_string(),
                title: "Tracking-like hostnames detected".to_string(),
                description: "External hosts with common tracking/ad-tech patterns were detected."
                    .to_string(),
                confidence: "low".to_string(),
                evidence: tracking_like_hits,
            });
        }
    }

    let wp_tracking_url_hit = evidence.iter().any(|e| {
        e.url.contains("pixel.wp.com") || e.url.contains("stats.wp.com") || e.url.contains("s.w.org")
    });
    if joined_code.contains("pixel.wp.com")
        || joined_code.contains("stats.wp.com")
        || joined_code.contains("s.w.org")
        || wp_tracking_url_hit
    {
        findings.push(Finding {
            tech_id: "wordpress-tracking".to_string(),
            category: "tracking".to_string(),
            severity: "high".to_string(),
            title: "WordPress-specific tracking signals".to_string(),
            description: "Signals for Jetpack/WordPress tracking or WP CDN components were detected."
                .to_string(),
            confidence: "medium".to_string(),
            evidence: evidence
                .iter()
                .filter(|e| {
                    e.url.contains("wp.com") || e.url.contains("s.w.org") || e.url.contains("pixel.wp.com")
                })
                .cloned()
                .collect(),
        });
    }

    if (analytics_detected || analytics_code_match) && cmp_detected {
        findings.push(Finding {
            tech_id: "possible-pre-consent-tracking".to_string(),
            category: "consent".to_string(),
            severity: "high".to_string(),
            title: "Possible tracking before consent".to_string(),
            description:
                "Tracking and CMP signals were detected together. Verify that tracking starts only after consent."
                    .to_string(),
            confidence: "medium".to_string(),
            evidence: evidence.iter().take(4).cloned().collect(),
        });
    }

    for rule in known_host_rules() {
        let hits: Vec<Evidence> = evidence
            .iter()
            .filter(|e| e.url.contains(&rule.host))
            .cloned()
            .collect();
        if !hits.is_empty() {
            findings.push(Finding {
                tech_id: rule.tech_id,
                category: rule.category,
                severity: rule.severity,
                title: rule.title,
                description: rule.description,
                confidence: "medium".to_string(),
                evidence: hits,
            });
        }
    }

    let urls = evidence.iter().map(|e| e.url.clone()).collect::<Vec<_>>();
    for rule in weighted_rules() {
        let (score, matched) = evaluate_weighted_rule(&rule, &urls, &joined_code);
        if score >= rule.threshold {
            let confidence = if score >= rule.threshold * 1.5 {
                "high"
            } else if score >= rule.threshold {
                "medium"
            } else {
                "low"
            };
            findings.push(Finding {
                tech_id: rule.id,
                category: rule.category,
                severity: rule.severity,
                title: rule.title,
                description: format!(
                    "{} | matched_indicators: {} | score: {:.2} threshold: {:.2}",
                    rule.description,
                    matched.join(", "),
                    score,
                    rule.threshold
                ),
                confidence: confidence.to_string(),
                evidence: evidence
                    .iter()
                    .filter(|e| matched.iter().any(|m| e.url.contains(m.rsplit(':').next().unwrap_or_default())))
                    .take(8)
                    .cloned()
                    .collect(),
            });
        }
    }

    merge_findings(findings)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ev(url: &str, kind: &str, content: Option<&str>) -> Evidence {
        Evidence {
            url: url.to_string(),
            kind: kind.to_string(),
            content: content.map(|s| s.to_string()),
        }
    }

    #[test]
    fn finds_analytics_by_host_and_code_signature() {
        let evidence = vec![
            ev("https://www.googletagmanager.com/gtag/js?id=UA-1-1", "script", None),
            ev(
                "inline:script:0",
                "inline_script",
                Some("gtag('config', 'UA-1-1');"),
            ),
        ];

        let findings = detect_findings("https://example.com", &evidence);
        let ids: Vec<&str> = findings.iter().map(|f| f.tech_id.as_str()).collect();

        assert!(ids.contains(&"analytics"));
        assert!(ids.contains(&"analytics-code-signature"));
    }

    #[test]
    fn finds_third_party_hosts_but_not_own_domain() {
        let evidence = vec![
            ev("https://example.com/app.js", "script", None),
            ev("https://cdn.example.com/chunk.js", "script", None),
            ev("https://fonts.googleapis.com/css?family=Inter", "stylesheet", None),
        ];

        let findings = detect_findings("https://example.com", &evidence);
        let third_party = findings
            .iter()
            .find(|f| f.tech_id == "third-party-requests")
            .expect("third-party finding should exist");

        assert_eq!(third_party.evidence.len(), 1);
        assert!(third_party.evidence[0].url.contains("fonts.googleapis.com"));
    }

    #[test]
    fn finds_known_services_from_catalog() {
        let evidence = vec![ev(
            "https://connect.facebook.net/en_US/fbevents.js",
            "script",
            None,
        )];

        let findings = detect_findings("https://example.com", &evidence);
        assert!(findings.iter().any(|f| f.tech_id == "meta-pixel"));
    }

    #[test]
    fn merges_same_tech_and_boosts_confidence_with_dynamic_evidence() {
        let evidence = vec![
            ev(
                "https://www.google-analytics.com/analytics.js",
                "script",
                Some("google-analytics.com/analytics.js"),
            ),
            ev(
                "https://www.google-analytics.com/collect?v=1",
                "dynamic_xhr",
                Some("status:200"),
            ),
        ];

        let findings = detect_findings("https://example.com", &evidence);
        let ga = findings
            .iter()
            .find(|f| f.tech_id == "google-analytics")
            .expect("google analytics finding should exist");
        assert_eq!(ga.confidence, "high");
        assert!(ga.evidence.len() >= 2);
    }

    #[test]
    fn detects_fingerprinting_signals_from_script_content() {
        let evidence = vec![ev(
            "inline:script:0",
            "inline_script",
            Some("const ctx = canvas.toDataURL(); const ac = new AudioContext();"),
        )];
        let findings = detect_findings("https://example.com", &evidence);
        assert!(findings
            .iter()
            .any(|f| f.tech_id == "fingerprinting-signal"));
    }

    #[test]
    fn detects_cmp_and_possible_pre_consent_tracking() {
        let evidence = vec![
            ev(
                "https://cdn.cookielaw.org/consent.js",
                "script",
                None,
            ),
            ev(
                "https://www.googletagmanager.com/gtag/js?id=UA-1-1",
                "script",
                Some("gtag('config', 'UA-1-1')"),
            ),
        ];
        let findings = detect_findings("https://example.com", &evidence);
        assert!(findings.iter().any(|f| f.tech_id == "cmp-detected"));
        assert!(findings
            .iter()
            .any(|f| f.tech_id == "possible-pre-consent-tracking"));
    }

    #[test]
    fn extracts_analytics_configuration_details() {
        let evidence = vec![ev(
            "https://www.googletagmanager.com/gtag/js?id=G-TEST123",
            "script",
            Some("gtag('config', 'G-TEST123'); gtag('config','UA-1-2'); var anonymize_ip=true;"),
        )];
        let findings = detect_findings("https://example.com", &evidence);
        let details = findings
            .iter()
            .find(|f| f.tech_id == "analytics-config-details")
            .expect("analytics details finding should exist");
        assert!(details.description.contains("GA IDs:"));
        assert!(details.description.contains("anonymize_ip: detected"));
    }

    #[test]
    fn detects_prefetch_hints_and_wp_assets() {
        let evidence = vec![
            ev("https://fonts.googleapis.com", "dns_prefetch", None),
            ev(
                "https://example.com/wp-content/themes/mytheme/style.css",
                "stylesheet",
                None,
            ),
            ev(
                "https://example.com/wp-content/plugins/cache-plugin/main.js",
                "script",
                None,
            ),
        ];
        let findings = detect_findings("https://example.com", &evidence);
        assert!(findings.iter().any(|f| f.tech_id == "prefetch-hints"));
        let wp = findings
            .iter()
            .find(|f| f.tech_id == "wordpress-theme-plugin-details")
            .expect("wp theme/plugin details finding should exist");
        assert!(wp.description.contains("mytheme"));
        assert!(wp.description.contains("cache-plugin"));
    }

    #[test]
    fn extracts_font_family_style_details() {
        let evidence = vec![ev(
            "inline:style:0",
            "inline_style",
            Some("body { font-family: 'Inter'; font-style: italic; font-weight: 400; }"),
        )];
        let findings = detect_findings("https://example.com", &evidence);
        let font_details = findings
            .iter()
            .find(|f| f.tech_id == "font-family-style-details")
            .expect("font family/style details finding should exist");
        assert!(font_details.description.contains("Inter"));
        assert!(font_details.description.contains("italic"));
        assert!(font_details.description.contains("400"));
    }

    #[test]
    fn matches_wordpress_risk_map_plugins() {
        let evidence = vec![ev(
            "https://example.com/wp-content/plugins/jetpack/modules/stats.js",
            "script",
            None,
        )];
        let findings = detect_findings("https://example.com", &evidence);
        let match_finding = findings
            .iter()
            .find(|f| f.tech_id == "wordpress-risk-map-match")
            .expect("wordpress risk map finding should exist");
        assert!(match_finding.description.contains("jetpack"));
        assert!(match_finding.description.contains("tracking"));
    }
}
