use crate::model::{Evidence, Finding};

fn hosts_match(url: &str, hosts: &[&str]) -> bool {
    hosts.iter().any(|h| url.contains(h))
}

pub fn detect_findings(_base_url: &str, evidence: &[Evidence]) -> Vec<Finding> {
    let mut findings = Vec::new();
    let joined_code = evidence
        .iter()
        .filter_map(|e| e.content.as_deref())
        .collect::<Vec<_>>()
        .join("\n");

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
    if !analytics_hits.is_empty() {
        findings.push(Finding {
            tech_id: "analytics".to_string(),
            category: "tracking".to_string(),
            title: "Analytics/Tracking gefunden".to_string(),
            description: "Externe Analytics- oder Tracking-Endpunkte wurden erkannt.".to_string(),
            confidence: "medium".to_string(),
            evidence: analytics_hits,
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
            title: "Analytics-Code-Signatur gefunden".to_string(),
            description: "Inline- oder externe Skripte enthalten typische Analytics-Signaturen."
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

    let fonts_hits: Vec<Evidence> = evidence
        .iter()
        .filter(|e| hosts_match(&e.url, &["fonts.googleapis.com", "fonts.gstatic.com", "typekit"]))
        .cloned()
        .collect();
    if !fonts_hits.is_empty() {
        findings.push(Finding {
            tech_id: "webfonts".to_string(),
            category: "fonts".to_string(),
            title: "Externe Webfonts gefunden".to_string(),
            description: "Mindestens eine externe Font-Quelle wurde erkannt.".to_string(),
            confidence: "high".to_string(),
            evidence: fonts_hits,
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
            title: "WordPress-Indikatoren gefunden".to_string(),
            description: "Die Seite zeigt Hinweise auf WordPress bzw. WP-Assets.".to_string(),
            confidence: "medium".to_string(),
            evidence: wp_hits,
        });
    }

    if joined_code.contains("pixel.wp.com")
        || joined_code.contains("stats.wp.com")
        || joined_code.contains("s.w.org")
    {
        findings.push(Finding {
            tech_id: "wordpress-tracking".to_string(),
            category: "tracking".to_string(),
            title: "WordPress-spezifische Tracking-Hinweise".to_string(),
            description: "Hinweise auf Jetpack/WordPress-Tracking oder WP-CDN-Komponenten wurden erkannt."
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

    findings
}
