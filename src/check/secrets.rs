//! Secrets and personal traces in the files and in the history.

use crate::project::{Project, home};
use crate::report::{Checked, Finding, Weight::*, finding, ran, skipped};
use crate::shut::on_path;
use anyhow::{Context, Result, ensure};
use std::path::Path;
use std::process::Command;

pub fn check(p: &Project) -> Checked {
    if on_path("gitleaks").is_none() {
        return skipped("gitleaks is not installed");
    }
    let mut found = files(p);
    // Only the project's own files: what git ignores is not handed on.
    let copy = tempfile::Builder::new().prefix("mihenk-").tempdir()?;
    for f in &p.files {
        if let Some(text) = p.read(f) {
            let to = copy.path().join(f);
            std::fs::create_dir_all(to.parent().unwrap_or(copy.path()))?;
            std::fs::write(to, text)?;
        }
    }
    found.extend(leaks("dir", copy.path(), "in the files")?);
    let mut seen = "files".to_owned();
    if p.root.join(".git").exists() {
        let commits =
            Command::new("git").arg("-C").arg(&p.root).args(["rev-list", "-n1", "--all"]).output()?;
        if commits.status.success() && !commits.stdout.is_empty() {
            found.extend(leaks("git", &p.root, "in the git history")?);
            seen += " and git history";
        }
    }
    ran(seen, found)
}

fn files(p: &Project) -> Vec<Finding> {
    let mut found = Vec::new();
    let mine = home().to_string_lossy().into_owned();
    for f in &p.files {
        let name = f.file_name().and_then(|n| n.to_str()).unwrap_or("");
        let place = f.display().to_string();
        let env = name == ".env" || (name.starts_with(".env.") && !name.contains("example"));
        if env || ["id_rsa", "id_ed25519", "credentials.json"].contains(&name) {
            found.push(finding(
                High,
                "A file that usually holds secrets is part of the project",
                &place,
                "Add it to .gitignore. If it was ever published, change what it holds.",
            ));
        }
        if let Ok(to) = std::fs::read_link(p.root.join(f))
            && to.is_absolute()
        {
            found.push(finding(
                Medium,
                "A link leads out of the project",
                &place,
                "Others will not have its target.",
            ));
        }
        let Some(text) = p.read(f) else { continue };
        if let Some(n) = text.lines().position(|l| l.contains(&mine)) {
            found.push(finding(
                Medium,
                "The path of this home folder, so the user name, stands in a file",
                format!("{place}:{}", n + 1),
                "Work the path out while running, or use a neutral example.",
            ));
        }
    }
    found
}

fn leaks(kind: &str, at: &Path, whence: &str) -> Result<Vec<Finding>> {
    let out = tempfile::NamedTempFile::new()?;
    let r = Command::new("gitleaks")
        .args([kind, "--no-banner", "--redact", "--exit-code", "0", "-l", "error"])
        .args(["--report-format", "json", "--report-path"])
        .arg(out.path())
        .arg(at)
        .output()?;
    ensure!(r.status.success(), "gitleaks: {}", String::from_utf8_lossy(&r.stderr).trim());
    let all: Vec<serde_json::Value> =
        serde_json::from_slice(&std::fs::read(out.path())?).context("gitleaks gave no report")?;
    Ok(all
        .iter()
        .map(|l| {
            let file = l["File"].as_str().unwrap_or("?");
            let file = Path::new(file).strip_prefix(at).unwrap_or(Path::new(file)).display();
            let commit: String = l["Commit"].as_str().unwrap_or("").chars().take(8).collect();
            let place = format!("{file}:{} {commit}", l["StartLine"]);
            let what = format!("Possible secret {whence}: {}", l["RuleID"].as_str().unwrap_or("?"));
            finding(
                High,
                what,
                place.trim_end(),
                "If it is real, revoke it first, then remove it. A published history stays published.",
            )
        })
        .collect())
}
