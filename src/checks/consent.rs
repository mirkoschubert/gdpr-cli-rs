use super::types::{CheckInput, ConsentCheck};
use std::collections::BTreeSet;

pub fn evaluate(input: &CheckInput<'_>) -> ConsentCheck {
    let mut providers = BTreeSet::new();
    let mut consent_detected = false;
    let mut pre_consent = false;

    for finding in input.findings {
        if finding.category == "consent" || finding.tech_id.contains("cmp") {
            consent_detected = true;
            providers.insert(finding.tech_id.clone());
        }
        if finding.tech_id.contains("pre-consent") {
            pre_consent = true;
        }
    }

    ConsentCheck {
        consent_signals_detected: consent_detected,
        providers: providers.into_iter().collect(),
        possible_pre_consent_tracking: pre_consent,
    }
}
