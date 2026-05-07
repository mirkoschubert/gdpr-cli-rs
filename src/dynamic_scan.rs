use anyhow::{Context, Result};
use std::process::Command;

use crate::model::Evidence;

pub fn run_dynamic_scan(url: &str) -> Result<Vec<Evidence>> {
    let script = r#"
import { chromium } from 'playwright';

const target = process.argv[1];
const browser = await chromium.launch({ headless: true });
const context = await browser.newContext();
const page = await context.newPage();

const items = [];

page.on('requestfinished', async (request) => {
  const response = await request.response();
  items.push({
    url: request.url(),
    kind: `dynamic_${request.resourceType()}`,
    content: response ? `status:${response.status()}` : null
  });
});

page.on('requestfailed', (request) => {
  items.push({
    url: request.url(),
    kind: `dynamic_${request.resourceType()}`,
    content: 'failed'
  });
});

await page.goto(target, { waitUntil: 'networkidle', timeout: 45000 });
await page.waitForTimeout(1500);
await browser.close();

console.log(JSON.stringify(items));
"#;

    let output = Command::new("node")
        .arg("--input-type=module")
        .arg("-e")
        .arg(script)
        .arg(url)
        .output()
        .context("could not run node/playwright bridge")?;

    if !output.status.success() {
        return Ok(Vec::new());
    }

    let stdout = String::from_utf8(output.stdout).context("invalid dynamic scanner output")?;
    let parsed: Vec<Evidence> =
        serde_json::from_str(stdout.trim()).unwrap_or_else(|_| Vec::<Evidence>::new());
    Ok(parsed)
}
