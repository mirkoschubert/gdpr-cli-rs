use crate::model::{Evidence, Finding};
use crate::rule_catalog::known_host_rules;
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
            title: "Analytics/Tracking gefunden".to_string(),
            description: "Externe Analytics- oder Tracking-Endpunkte wurden erkannt.".to_string(),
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
            title: "Consent-Management Hinweise gefunden".to_string(),
            description: "Es wurden Hinweise auf ein Cookie-/Consent-Management-System erkannt."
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
            title: "Fingerprinting-Signale erkannt".to_string(),
            description:
                "Im JavaScript wurden APIs/Muster erkannt, die auf Browser-Fingerprinting hindeuten koennen."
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
            severity: "info".to_string(),
            title: "WordPress-Indikatoren gefunden".to_string(),
            description: "Die Seite zeigt Hinweise auf WordPress bzw. WP-Assets.".to_string(),
            confidence: "medium".to_string(),
            evidence: wp_hits,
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
                title: "Externe Drittanbieter-Aufrufe gefunden".to_string(),
                description: "Die Seite bindet Ressourcen von externen Hosts ein, die datenschutzrechtlich relevant sein koennen."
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
                title: "Tracking-verdächtige Hostnamen gefunden".to_string(),
                description: "Externe Hosts mit typischen Tracking-/AdTech-Mustern wurden erkannt."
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

    if (analytics_detected || analytics_code_match) && cmp_detected {
        findings.push(Finding {
            tech_id: "possible-pre-consent-tracking".to_string(),
            category: "consent".to_string(),
            severity: "high".to_string(),
            title: "Moegliches Tracking vor Consent".to_string(),
            description:
                "Tracking- und CMP-Hinweise wurden gleichzeitig erkannt. Bitte pruefen, ob Tracking erst nach Einwilligung startet."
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
}
