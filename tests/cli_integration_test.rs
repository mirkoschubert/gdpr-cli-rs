use assert_cmd::Command;
use serde_json::Value;
use std::fs;
use tempfile::NamedTempFile;

fn write_fixture_file() -> NamedTempFile {
    let file = NamedTempFile::new().expect("temp file should be creatable");
    let html = r#"
        <html>
          <head>
            <meta name="generator" content="WordPress 6.0" />
            <link rel="stylesheet" href="https://fonts.googleapis.com/css?family=Inter" />
            <script src="https://www.googletagmanager.com/gtag/js?id=UA-1-1"></script>
          </head>
          <body>
            <script>gtag('config', 'UA-1-1');</script>
            <img src="https://pixel.wp.com/g.gif" />
          </body>
        </html>
    "#;
    fs::write(file.path(), html).expect("fixture should be writable");
    file
}

#[test]
fn scan_input_file_outputs_json_findings() {
    let file = write_fixture_file();

    let output = Command::cargo_bin("gdpr-cli-rs")
        .expect("binary should build")
        .args([
            "scan",
            "https://example.com",
            "--input-file",
            file.path().to_str().expect("utf8 path"),
            "--output",
            "json",
        ])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();

    let parsed: Value = serde_json::from_slice(&output).expect("valid JSON output");
    assert!(parsed.get("checks").is_some(), "checks section should exist");
    let arr = parsed
        .get("findings")
        .and_then(|v| v.as_array())
        .expect("findings array");
    assert!(!arr.is_empty(), "expected at least one finding");

    let ids: Vec<&str> = arr
        .iter()
        .filter_map(|v| v.get("tech_id").and_then(|t| t.as_str()))
        .collect();
    assert!(ids.contains(&"analytics"));
    assert!(ids.contains(&"webfonts"));

    let severities: Vec<&str> = arr
        .iter()
        .filter_map(|v| v.get("severity").and_then(|s| s.as_str()))
        .collect();
    assert!(severities.iter().any(|s| *s == "high" || *s == "warn"));
}

#[test]
fn scan_input_file_outputs_human_readable_findings() {
    let file = write_fixture_file();

    Command::cargo_bin("gdpr-cli-rs")
        .expect("binary should build")
        .args([
            "scan",
            "https://example.com",
            "--input-file",
            file.path().to_str().expect("utf8 path"),
            "--output",
            "human",
        ])
        .assert()
        .success()
        .stdout(predicates::str::contains("Analytics/Tracking detected"));
}

#[test]
fn scan_writes_json_report_to_out_file() {
    let input_file = write_fixture_file();
    let out_file = NamedTempFile::new().expect("out file should be creatable");

    Command::cargo_bin("gdpr-cli-rs")
        .expect("binary should build")
        .args([
            "scan",
            "https://example.com",
            "--input-file",
            input_file.path().to_str().expect("utf8 path"),
            "--output",
            "json",
            "--out",
            out_file.path().to_str().expect("utf8 path"),
        ])
        .assert()
        .success();

    let written = fs::read_to_string(out_file.path()).expect("output file should be readable");
    let parsed: Value = serde_json::from_str(&written).expect("output file should contain json");
    assert!(
        parsed.get("scan").is_some() && parsed.get("findings").is_some(),
        "report file should contain structured scan + findings JSON"
    );
}

#[test]
fn scan_accepts_base_url_without_scheme_in_input_file_mode() {
    let input_file = write_fixture_file();

    Command::cargo_bin("gdpr-cli-rs")
        .expect("binary should build")
        .args([
            "scan",
            "spiegel.de",
            "--input-file",
            input_file.path().to_str().expect("utf8 path"),
            "--output",
            "json",
        ])
        .assert()
        .success();
}
