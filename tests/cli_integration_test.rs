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
    let arr = parsed.as_array().expect("top-level array");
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
        .stdout(predicates::str::contains("Analytics/Tracking gefunden"));
}
