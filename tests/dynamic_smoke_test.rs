use gdpr_cli_rs::dynamic_scan::run_dynamic_scan;

#[tokio::test]
async fn dynamic_scan_smoke_test_opt_in() {
    let enabled = std::env::var("GDPR_CLI_RUN_DYNAMIC_SMOKE")
        .map(|v| {
            let normalized = v.trim().to_ascii_lowercase();
            normalized == "1" || normalized == "true" || normalized == "yes"
        })
        .unwrap_or(false);

    if !enabled {
        eprintln!("Skipping dynamic smoke test (set GDPR_CLI_RUN_DYNAMIC_SMOKE=1 to enable).");
        return;
    }

    let evidence = run_dynamic_scan("https://example.com")
        .await
        .expect("dynamic scan should run when smoke test is explicitly enabled");
    assert!(
        !evidence.is_empty(),
        "dynamic scan should capture at least one request for example.com"
    );
}
