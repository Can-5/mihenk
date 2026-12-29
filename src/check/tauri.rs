//! The settings of a Tauri program: how much a web page inside its window may do.

use crate::project::Project;
use crate::report::{Checked, Weight::*, finding, ran, skipped};
use serde_json::Value;

/// Rights that reach far when a page is taken over.
const WIDE: [(&str, &str); 4] = [
    ("shell:allow-execute", "start programs"),
    ("shell:allow-spawn", "start programs"),
    ("fs:allow-home-write-recursive", "write anywhere in the home folder"),
    ("fs:allow-home-read-recursive", "read the whole home folder"),
];

pub fn check(p: &Project) -> Checked {
    let (mut found, mut seen) = (Vec::new(), 0);
    for f in p.named("tauri.conf.json") {
        let Some(j) = p.read(f).and_then(|t| serde_json::from_str::<Value>(&t).ok()) else { continue };
        seen += 1;
        let place = f.display().to_string();
        let s = &j["app"]["security"];
        if s["csp"].is_null() {
            found.push(finding(
                Medium,
                "The window has no content security policy",
                &place,
                "Set app.security.csp, at least \"default-src 'self'\".",
            ));
        } else if s["csp"].to_string().contains("'unsafe-eval'") {
            found.push(finding(
                Medium,
                "The content security policy allows eval",
                &place,
                "Remove 'unsafe-eval'.",
            ));
        }
        if s["dangerousDisableAssetCspModification"] == true {
            found.push(finding(
                Medium,
                "The protection of the content security policy is switched off",
                &place,
                "Remove dangerousDisableAssetCspModification.",
            ));
        }
        if s["assetProtocol"]["scope"].to_string().contains("\"**") {
            found.push(finding(High, "The page can read every file", &place, "Narrow assetProtocol.scope."));
        }
    }
    for f in &p.files {
        let in_capabilities = f.parent().is_some_and(|d| d.ends_with("capabilities"));
        if !in_capabilities || f.extension().is_none_or(|e| e != "json") {
            continue;
        }
        let Some(j) = p.read(f).and_then(|t| serde_json::from_str::<Value>(&t).ok()) else { continue };
        let place = f.display().to_string();
        if j["remote"]["urls"].as_array().is_some_and(|u| !u.is_empty()) {
            found.push(finding(
                High,
                "Pages from the web get rights in the program",
                &place,
                "Remove remote.urls, or name one trusted address and the fewest rights.",
            ));
        }
        for right in j["permissions"].as_array().into_iter().flatten() {
            let name = right.as_str().or(right["identifier"].as_str()).unwrap_or("");
            if let Some((_, what)) = WIDE.iter().find(|(n, _)| *n == name) {
                found.push(finding(
                    Medium,
                    format!("The page may {what} ({name})"),
                    &place,
                    "Offer a command in Rust that does only the one thing needed.",
                ));
            }
        }
    }
    if seen == 0 {
        return skipped("not a Tauri program");
    }
    ran(format!("{seen} settings file(s) and the capabilities"), found)
}
