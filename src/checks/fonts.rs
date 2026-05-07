use super::types::{CheckInput, FontsCheck};
use regex::Regex;
use std::collections::BTreeSet;

pub fn evaluate(input: &CheckInput<'_>) -> FontsCheck {
    let mut families = BTreeSet::new();
    let mut styles = BTreeSet::new();
    let mut weights = BTreeSet::new();

    let family_re = Regex::new(r"font-family\s*:\s*([^;]+);").expect("valid font family regex");
    let style_re = Regex::new(r"font-style\s*:\s*([^;]+);").expect("valid font style regex");
    let weight_re = Regex::new(r"font-weight\s*:\s*([^;]+);").expect("valid font weight regex");

    for ev in input.evidence {
        if ev.kind != "inline_style" && ev.kind != "stylesheet_body" {
            continue;
        }
        if let Some(content) = &ev.content {
            for cap in family_re.captures_iter(content) {
                if let Some(value) = cap.get(1) {
                    families.insert(value.as_str().trim_matches('\'').trim_matches('"').trim().to_string());
                }
            }
            for cap in style_re.captures_iter(content) {
                if let Some(value) = cap.get(1) {
                    styles.insert(value.as_str().trim().to_string());
                }
            }
            for cap in weight_re.captures_iter(content) {
                if let Some(value) = cap.get(1) {
                    weights.insert(value.as_str().trim().to_string());
                }
            }
        }
    }

    FontsCheck {
        families: families.into_iter().collect(),
        styles: styles.into_iter().collect(),
        weights: weights.into_iter().collect(),
    }
}
