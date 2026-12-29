//! Semgrep's own rules. They come from semgrep.dev; the source stays on this computer.

use crate::project::Project;
use crate::report::{Checked, Weight::*, finding, ran, skipped};
use crate::shut::on_path;
use anyhow::Context;
use std::process::Command;

pub fn check(p: &Project) -> Checked {
    if on_path("semgrep").is_none() {
        return skipped("not installed; uv tool install semgrep");
    }
    let out = Command::new("semgrep")
        .args(["scan", "--config", "p/default", "--json", "--quiet", "--metrics", "off"])
        .args(["--disable-version-check", "--timeout", "10", "--exclude", "target", "."])
        .current_dir(&p.root)
        .output()?;
    let j: serde_json::Value = serde_json::from_slice(&out.stdout)
        .with_context(|| String::from_utf8_lossy(&out.stderr).chars().take(300).collect::<String>())?;
    let found = j["results"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|r| {
            let weight = match r["extra"]["severity"].as_str() {
                Some("ERROR" | "CRITICAL" | "HIGH") => High,
                Some("WARNING" | "MEDIUM") => Medium,
                _ => Low,
            };
            let rule = r["check_id"].as_str().unwrap_or("?").rsplit('.').next().unwrap_or("?");
            let place = format!("{}:{}", r["path"].as_str().unwrap_or("?"), r["start"]["line"]);
            let text: String =
                r["extra"]["message"].as_str().unwrap_or("").split_whitespace().collect::<Vec<_>>().join(" ");
            finding(weight, format!("Semgrep: {rule}"), place, text.chars().take(260).collect::<String>())
        })
        .collect();
    let seen = j["paths"]["scanned"].as_array().map_or(0, Vec::len);
    ran(format!("{seen} files against the rules of p/default"), found)
}
