//! Builds and tests a clean copy, as a stranger would get it: only the project's own files, no
//! network, no home folder. Finds forgotten files, paths of this computer and unsteady tests.

use crate::project::Project;
use crate::report::{Checked, Finding, Weight::*, finding, ran, skipped};
use crate::shut::{Ran, Shut, on_path, tail};
use anyhow::Result;
use std::path::{Path, PathBuf};
use std::time::Duration;

const MOST: Duration = Duration::from_secs(540);

pub fn check(p: &Project) -> Checked {
    let copy = tempfile::Builder::new().prefix("mihenk-").tempdir()?;
    let real = copy.path().join("copy");
    for f in &p.files {
        let to = real.join(f);
        std::fs::create_dir_all(to.parent().unwrap_or(&real))?;
        let from = p.root.join(f);
        if from.is_symlink() {
            std::os::unix::fs::symlink(std::fs::read_link(&from)?, &to)?;
        } else if from.is_file() {
            std::fs::copy(&from, &to)?;
        }
    }
    let inside = Path::new("/tmp/project");
    let modules: Vec<PathBuf> = p
        .named("package.json")
        .filter_map(|f| f.parent().map(|d| d.join("node_modules")))
        .filter(|m| p.root.join(m).is_dir())
        .collect();
    // Kept between runs, since building everything anew takes minutes.
    let built = cache(p)?;
    let run = |folder: &Path, line: &[&str]| -> Result<Ran> {
        let mut s = Shut::new()?.write(&real, inside).write(&built, Path::new("/tmp/built"));
        for m in &modules {
            std::fs::create_dir_all(real.join(m))?;
            s = s.borrow(&p.root.join(m), &inside.join(m));
        }
        s.set("CARGO_TARGET_DIR", "/tmp/built/target")
            .set("CARGO_NET_OFFLINE", "true")
            // Without these the results take gigabytes.
            .set("CARGO_INCREMENTAL", "0")
            .set("CARGO_PROFILE_DEV_DEBUG", "0")
            .set("CARGO_PROFILE_TEST_DEBUG", "0")
            .run(&inside.join(folder), line, MOST)
    };

    let (mut done, mut found, mut missing) = (Vec::new(), Vec::new(), Vec::new());
    let mut step = |name: String, folder: &Path, line: &[&str], again: bool| -> Result<()> {
        let first = run(folder, line)?;
        if first.never_began() {
            missing.push(name);
            return Ok(());
        }
        if let Some(f) = judge(&name, &first) {
            found.push(f);
        } else if again {
            // Tests that pass once and fail once are worse than none.
            for _ in 0..2 {
                if let Some(mut f) = judge(&name, &run(folder, line)?) {
                    f.what = format!("{name} passes only sometimes");
                    found.push(f);
                    break;
                }
            }
        }
        done.push(name);
        Ok(())
    };

    // Web parts first: a Tauri program needs them to build.
    for f in p.named("package.json") {
        let folder = f.parent().unwrap_or(Path::new(""));
        let Some(j) = p.read(f).and_then(|t| serde_json::from_str::<serde_json::Value>(&t).ok()) else {
            continue;
        };
        if !modules.contains(&folder.join("node_modules")) {
            continue;
        }
        let tool = if p.root.join(folder).join("pnpm-lock.yaml").is_file() { "pnpm" } else { "npm" };
        for script in ["build", "test"] {
            let command = j["scripts"][script].as_str().unwrap_or("");
            // A watching test runner never ends; npm's own stand-in always fails.
            if !command.is_empty() && !command.contains("no test specified") {
                let name = format!("{tool} run {script} in ./{}", folder.display());
                step(name, folder, &[tool, "run", script], script == "test")?;
            }
        }
    }
    if p.has("Cargo.toml") {
        let line = ["cargo", "test", "--workspace", "--quiet"];
        step("cargo test".into(), Path::new(""), &line, true)?;
    }
    if p.has("project.godot") && on_path("godot").is_some() {
        step("godot import".into(), Path::new(""), &["godot", "--headless", "--import"], false)?;
        let line = ["godot", "--headless", "--quit-after", "300"];
        step("godot run".into(), Path::new(""), &line, false)?;
    }
    let python = p.files.iter().any(|f| {
        f.file_name().and_then(|n| n.to_str()).is_some_and(|n| n.starts_with("test_") && n.ends_with(".py"))
    });
    if python {
        step("python tests".into(), Path::new(""), &["python3", "-m", "pytest", "-q"], true)?;
    }
    if done.is_empty() && !missing.is_empty() {
        return skipped(format!("no such program in the sandbox for: {}", missing.join(", ")));
    }
    if done.is_empty() {
        return skipped("found nothing here that it knows how to build or test");
    }
    let left = if missing.is_empty() {
        String::new()
    } else {
        format!("; NOT RUN, program missing: {}", missing.join(", "))
    };
    ran(format!("clean copy without network: {}{left}", done.join(", ")), found)
}

fn judge(name: &str, r: &Ran) -> Option<Finding> {
    let advice = "Compare with a build in the real folder. If that works, a file is missing from \
                  the project or a path of this computer is built in.";
    let what = match r.status {
        None => format!("{name} did not end within {} s in a clean copy", MOST.as_secs()),
        Some(s) if !s.success() => format!("{name} fails in a clean copy"),
        // Godot reports broken scripts but still ends well.
        Some(_) if name.starts_with("godot") && r.output.contains("SCRIPT ERROR") => {
            format!("{name} reports script errors")
        }
        Some(_) => return None,
    };
    Some(finding(High, what, format!("last lines:\n    {}", tail(&r.output, 14)), advice))
}

/// Build results of a project. Those of projects not checked for a week are removed.
fn cache(p: &Project) -> Result<PathBuf> {
    let all = crate::state_dir("built")?;
    let own = all.join(crate::name_of(&p.root));
    std::fs::create_dir_all(&own)?;
    std::fs::write(own.join("used"), "")?;
    for e in std::fs::read_dir(&all)?.flatten().filter(|e| e.path() != own) {
        let used = e.path().join("used").metadata().and_then(|m| m.modified()).ok();
        if used.and_then(|u| u.elapsed().ok()).is_none_or(|a| a > Duration::from_secs(7 * 86400)) {
            std::fs::remove_dir_all(e.path())?;
        }
    }
    Ok(own)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_missing_tool_is_not_a_fault_of_the_project() {
        let r = Shut::new().unwrap().run(Path::new("/tmp"), ["no-such-program-here"], MOST).unwrap();
        assert!(r.never_began(), "{}", r.output);
        let r = Shut::new().unwrap().run(Path::new("/tmp"), ["false"], MOST).unwrap();
        assert!(!r.never_began() && judge("x", &r).is_some());
    }
}
