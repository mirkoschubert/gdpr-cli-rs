use super::types::{AnalyticsCheck, CheckInput};
use regex::Regex;
use std::collections::BTreeSet;

pub fn evaluate(input: &CheckInput<'_>) -> AnalyticsCheck {
    let gtm_id_re = Regex::new(r"GTM-[A-Z0-9]+").expect("valid gtm regex");
    let ga_id_re =
        Regex::new(r"(UA-\d+-\d+|G-[A-Z0-9]*\d[A-Z0-9]*)").expect("valid ga regex");
    let matomo_site_re =
        Regex::new(r#"setSiteId\(['"]?(\d+)['"]?\)"#).expect("valid matomo regex");

    let joined_code = input
        .evidence
        .iter()
        .filter_map(|e| e.content.as_deref())
        .collect::<Vec<_>>()
        .join("\n");
    let joined_code_lower = joined_code.to_ascii_lowercase();

    let mut gtm_ids = BTreeSet::new();
    let mut ga_ids = BTreeSet::new();
    let mut matomo_ids = BTreeSet::new();

    for m in gtm_id_re.find_iter(&joined_code) {
        gtm_ids.insert(m.as_str().to_string());
    }
    for m in ga_id_re.find_iter(&joined_code) {
        ga_ids.insert(m.as_str().to_string());
    }
    for cap in matomo_site_re.captures_iter(&joined_code) {
        if let Some(id) = cap.get(1) {
            matomo_ids.insert(id.as_str().to_string());
        }
    }
    for ev in input.evidence {
        for m in gtm_id_re.find_iter(&ev.url) {
            gtm_ids.insert(m.as_str().to_string());
        }
        for m in ga_id_re.find_iter(&ev.url) {
            ga_ids.insert(m.as_str().to_string());
        }
    }

    AnalyticsCheck {
        ga_ids: ga_ids.into_iter().collect(),
        gtm_ids: gtm_ids.into_iter().collect(),
        matomo_ids: matomo_ids.into_iter().collect(),
        anonymize_ip: joined_code_lower.contains("anonymize_ip")
            || joined_code_lower.contains("anonymizeip"),
        force_ssl: joined_code_lower.contains("forcessl")
            || joined_code_lower.contains("force_ssl"),
    }
}
