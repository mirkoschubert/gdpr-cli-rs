pub mod analytics;
pub mod consent;
pub mod fonts;
pub mod information;
pub mod prefetching;
pub mod ssl;
pub mod tracking;
pub mod types;
pub mod wordpress;

use types::{CheckInput, ChecksReport};

pub fn evaluate_all(input: &CheckInput<'_>) -> ChecksReport {
    ChecksReport {
        information: information::evaluate(input),
        ssl: ssl::evaluate(input),
        analytics: analytics::evaluate(input),
        fonts: fonts::evaluate(input),
        prefetching: prefetching::evaluate(input),
        wordpress: wordpress::evaluate(input),
        consent: consent::evaluate(input),
        tracking: tracking::evaluate(input),
    }
}
