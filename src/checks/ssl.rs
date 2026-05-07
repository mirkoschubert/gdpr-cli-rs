use super::types::{CheckInput, SslCheck};

pub fn evaluate(input: &CheckInput<'_>) -> SslCheck {
    let mut check = SslCheck::default();
    if let Some(summary) = input.page_summary {
        check.https_enabled = summary.https_enabled;
        if let Some(ssl) = &summary.ssl {
            check.common_name = ssl.common_name.clone();
            check.issuer_country = ssl.issuer_country.clone();
            check.issuer_org = ssl.issuer_org.clone();
            check.issuer_cn = ssl.issuer_cn.clone();
            check.valid_from = ssl.valid_from.clone();
            check.valid_to = ssl.valid_to.clone();
            check.serial_number = ssl.serial_number.clone();
            check.fingerprint_sha1 = ssl.fingerprint_sha1.clone();
            check.fingerprint_sha256 = ssl.fingerprint_sha256.clone();
        }
    }
    check
}
