mod check;
mod hook;
mod project;
mod report;
mod shut;

use anyhow::{Context, Result, bail};
use project::Project;
use report::{Outcome, Report, Weight};
use sha2::{Digest, Sha256};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

const HELP: &str = "Mihenk checks a finished program again, in another way, and tests its security.

mihenk check FOLDER [--only a,b] [--skip a,b] [--json]
    fresh         builds and tests a clean copy without network
    secrets       secrets and personal traces in files and git history
    dependencies  known weaknesses of the used versions (asks osv.dev)
    code          risky patterns in the source
    semgrep       Semgrep's rules, if it is installed
    tauri         rights of the window in Tauri programs
    binary        protections and traces in release builds
    hostile       odd arguments for command-line programs
mihenk web http://localhost:PORT [--json]
    attacks a web program that runs on this computer; sends GET only

Exit code: 0 nothing heavy found, 1 a high or medium finding, 2 a check broke or the call was wrong.";

/// A folder of Mihenk's own, outside every project.
fn state_dir(part: &str) -> Result<PathBuf> {
    let base = match std::env::var_os("XDG_STATE_HOME").map(PathBuf::from).filter(|d| d.is_absolute()) {
        Some(d) => d,
        None => project::home().join(".local/state"),
    };
    let d = base.join("mihenk").join(part);
    std::fs::create_dir_all(&d)?;
    Ok(d)
}

/// A file name for a path.
fn name_of(p: &Path) -> String {
    let hash = Sha256::digest(p.as_os_str().as_encoded_bytes());
    hash.iter().take(10).map(|b| format!("{b:02x}")).collect()
}

struct Call {
    rest: Vec<String>,
    only: Option<Vec<String>>,
    skip: Vec<String>,
    json: bool,
}

fn read(arguments: &[String]) -> Result<Call> {
    let mut c = Call { rest: Vec::new(), only: None, skip: Vec::new(), json: false };
    let names = |v: Option<&String>| -> Result<Vec<String>> {
        let all: Vec<String> =
            v.context("a list of checks is missing")?.split(',').map(str::to_owned).collect();
        if let Some(odd) = all.iter().find(|a| !check::ALL.iter().any(|(n, _)| n == a)) {
            bail!("there is no check \"{odd}\"");
        }
        Ok(all)
    };
    let mut a = arguments.iter();
    while let Some(w) = a.next() {
        match w.as_str() {
            "--json" => c.json = true,
            "--only" => c.only = Some(names(a.next())?),
            "--skip" => c.skip = names(a.next())?,
            w if w.starts_with("--") => bail!("unknown option {w}"),
            w => c.rest.push(w.to_owned()),
        }
    }
    Ok(c)
}

fn outcome(c: report::Checked) -> Outcome {
    c.unwrap_or_else(|e| Outcome::Failed { reason: format!("{e:#}") })
}

fn tell(r: &Report, json: bool) -> Result<ExitCode> {
    if json {
        println!("{}", serde_json::to_string_pretty(r)?);
    } else {
        print!("{}", r.text());
    }
    let broke = r.checks.iter().any(|(_, o)| matches!(o, Outcome::Failed { .. }));
    let heavy = r.findings().any(|f| f.weight != Weight::Low);
    Ok(ExitCode::from(if broke {
        2
    } else if heavy {
        1
    } else {
        0
    }))
}

fn run() -> Result<ExitCode> {
    let a: Vec<String> = std::env::args_os().skip(1).map(|a| a.to_string_lossy().into_owned()).collect();
    match a.first().map(String::as_str) {
        Some("check") => {
            let c = read(&a[1..])?;
            let [folder] = c.rest.as_slice() else { bail!("name one folder") };
            let p = Project::open(Path::new(folder))?;
            let wanted = |n: &str| {
                c.only.as_ref().is_none_or(|o| o.iter().any(|x| x == n)) && !c.skip.iter().any(|x| x == n)
            };
            // The checks do not depend on each other; only "fresh" is heavy.
            let checks = std::thread::scope(|s| {
                let all: Vec<_> = check::ALL
                    .iter()
                    .filter(|(n, _)| wanted(n))
                    .map(|(n, f)| (n.to_string(), s.spawn(|| outcome(f(&p)))))
                    .collect();
                all.into_iter()
                    .map(|(n, h)| {
                        (n, h.join().unwrap_or(Outcome::Failed { reason: "the check itself crashed".into() }))
                    })
                    .collect()
            });
            let r = Report { target: p.root.display().to_string(), checks };
            if c.only.is_none() {
                hook::checked(&p)?;
            }
            tell(&r, c.json)
        }
        Some("web") => {
            let c = read(&a[1..])?;
            let [address] = c.rest.as_slice() else { bail!("name one address") };
            let checks = vec![("web".to_owned(), outcome(check::web::check(address)))];
            tell(&Report { target: address.clone(), checks }, c.json)
        }
        Some("hook") => {
            let mut text = String::new();
            std::io::stdin().take(32 << 20).read_to_string(&mut text)?;
            let call = serde_json::from_str(&text)?;
            match a.get(1).map(String::as_str) {
                Some("note") => hook::note(&call)?,
                Some("stop") => {
                    if let Some(s) = hook::stop(&call)? {
                        println!("{s}");
                    }
                }
                _ => bail!("unknown hook"),
            }
            Ok(ExitCode::SUCCESS)
        }
        Some("--version") => {
            println!("mihenk {}", env!("CARGO_PKG_VERSION"));
            Ok(ExitCode::SUCCESS)
        }
        Some("--help" | "-h" | "help") => {
            println!("{HELP}");
            Ok(ExitCode::SUCCESS)
        }
        _ => {
            eprintln!("{HELP}");
            Ok(ExitCode::from(2))
        }
    }
}

fn main() -> ExitCode {
    run().unwrap_or_else(|e| {
        eprintln!("mihenk: {e:#}");
        // A hook that breaks must not hold Claude up: 2 would mean "stop" there.
        ExitCode::from(if std::env::args_os().nth(1).is_some_and(|a| a == "hook") { 0 } else { 2 })
    })
}
