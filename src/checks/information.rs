use super::types::{CheckInput, InformationCheck};
use url::Url;

pub fn evaluate(input: &CheckInput<'_>) -> InformationCheck {
    let mut check = InformationCheck {
        host: Url::parse(input.final_url)
            .ok()
            .and_then(|u| u.host_str().map(|h| h.to_string())),
        ..InformationCheck::default()
    };

    if let Some(summary) = input.page_summary {
        check.title = summary.title.clone();
        check.description = summary.description.clone();
        check.generators = summary.generators.clone();
    }

    check
}
