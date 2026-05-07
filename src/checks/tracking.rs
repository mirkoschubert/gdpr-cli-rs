use super::types::{CheckInput, TrackingCheck};
use std::collections::BTreeSet;
use url::Url;

pub fn evaluate(input: &CheckInput<'_>) -> TrackingCheck {
    let tracking_findings = input
        .findings
        .iter()
        .filter(|f| f.category == "tracking" || f.category == "analytics")
        .collect::<Vec<_>>();

    let high_risk = tracking_findings
        .iter()
        .filter(|f| f.severity == "high")
        .map(|f| f.title.clone())
        .collect::<Vec<_>>();

    let mut third_party_hosts = BTreeSet::new();
    let base_host = Url::parse(input.normalized_url)
        .ok()
        .and_then(|u| u.host_str().map(|h| h.to_string()))
        .unwrap_or_default();

    for ev in input.evidence {
        if let Ok(url) = Url::parse(&ev.url)
            && let Some(host) = url.host_str()
        {
            let host = host.to_string();
            if !base_host.is_empty()
                && host != base_host
                && !host.ends_with(&format!(".{base_host}"))
            {
                third_party_hosts.insert(host);
            }
        }
    }

    TrackingCheck {
        tracking_findings_total: tracking_findings.len(),
        high_risk_findings: high_risk,
        third_party_hosts: third_party_hosts.into_iter().collect(),
    }
}
