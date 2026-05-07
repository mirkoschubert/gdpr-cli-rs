use gdpr_cli_rs::run_detection_on_html;

#[test]
fn fixture_html_detects_tracking_fonts_and_wordpress_signals() {
    let html = r#"
        <html>
          <head>
            <meta name="generator" content="WordPress 6.0" />
            <link rel="stylesheet" href="https://fonts.googleapis.com/css?family=Inter" />
            <script src="https://www.googletagmanager.com/gtag/js?id=UA-1-1"></script>
          </head>
          <body>
            <script>
              gtag('config', 'UA-1-1');
            </script>
            <img src="https://pixel.wp.com/g.gif" />
          </body>
        </html>
    "#;

    let findings = run_detection_on_html("https://example.com", html);
    let ids: Vec<&str> = findings.iter().map(|f| f.tech_id.as_str()).collect();

    assert!(ids.contains(&"analytics"));
    assert!(ids.contains(&"analytics-code-signature"));
    assert!(ids.contains(&"webfonts"));
    assert!(ids.contains(&"wordpress"));
    assert!(ids.contains(&"wordpress-tracking"));
    assert!(ids.contains(&"third-party-requests"));
}
