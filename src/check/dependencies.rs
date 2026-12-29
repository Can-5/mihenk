//! Known weaknesses in the exact versions that the project uses, asked from osv.dev.
//! Only names and versions of packages from the public registries are sent.

use crate::project::Project;
use crate::report::{Checked, Finding, Weight, Weight::*, finding, ran, skipped};
use anyhow::{Context, Result};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

type Package = (&'static str, String, String);

pub fn check(p: &Project) -> Checked {
    let mut all: BTreeSet<Package> = BTreeSet::new();
    let mut locks = Vec::new();
    for (name, read) in [
        ("Cargo.lock", cargo as fn(&str) -> Vec<Package>),
        ("package-lock.json", npm),
        ("pnpm-lock.yaml", pnpm),
        ("uv.lock", uv),
        ("requirements.txt", pip),
    ] {
        for f in p.named(name) {
            if let Some(t) = p.read(f) {
                all.extend(read(&t));
                locks.push(f.display().to_string());
            }
        }
    }
    if locks.is_empty() {
        return skipped("no lock file, so the exact versions are unknown");
    }
    let all: Vec<Package> = all.into_iter().collect();
    let found = ask(&all).context("osv.dev could not be asked")?;
    ran(format!("{} packages from {}", all.len(), locks.join(", ")), found)
}

fn ask(all: &[Package]) -> Result<Vec<Finding>> {
    let web: ureq::Agent =
        ureq::Agent::config_builder().timeout_global(Some(Duration::from_secs(30))).build().into();
    let mut hits: BTreeMap<String, Vec<&Package>> = BTreeMap::new();
    for some in all.chunks(500) {
        let q: Vec<Value> = some
            .iter()
            .map(|(e, n, v)| json!({"package": {"ecosystem": e, "name": n}, "version": v}))
            .collect();
        let r: Value = web
            .post("https://api.osv.dev/v1/querybatch")
            .send_json(json!({"queries": q}))?
            .body_mut()
            .read_json()?;
        let results = r["results"].as_array().context("odd answer")?;
        anyhow::ensure!(results.len() == some.len(), "odd answer");
        for (package, r) in some.iter().zip(results) {
            for id in r["vulns"].as_array().into_iter().flatten().filter_map(|v| v["id"].as_str()) {
                hits.entry(id.to_owned()).or_default().push(package);
            }
        }
    }
    let mut found: Vec<Finding> = Vec::new();
    let mut known: BTreeSet<String> = BTreeSet::new();
    for (id, packages) in &hits {
        // The same weakness is often listed by two offices.
        if known.contains(id) {
            continue;
        }
        let v: Value =
            web.get(format!("https://api.osv.dev/v1/vulns/{id}")).call()?.body_mut().read_json()?;
        known.extend(
            v["aliases"].as_array().into_iter().flatten().filter_map(|a| a.as_str()).map(str::to_owned),
        );
        let summary =
            v["summary"].as_str().or(v["details"].as_str()).unwrap_or("").lines().next().unwrap_or("");
        let place: Vec<String> = packages.iter().map(|(_, n, v)| format!("{n} {v}")).collect();
        let fixed: BTreeSet<&str> = v["affected"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|a| packages.iter().any(|p| a["package"]["name"] == p.1.as_str()))
            .flat_map(|a| a["ranges"].as_array().into_iter().flatten())
            .flat_map(|r| r["events"].as_array().into_iter().flatten())
            .filter_map(|e| e["fixed"].as_str())
            .collect();
        let advice = if fixed.is_empty() {
            "No fixed version is known. See whether the weak part is used at all.".to_owned()
        } else {
            format!("Fixed in: {}.", fixed.into_iter().collect::<Vec<_>>().join(", "))
        };
        found.push(finding(weight(&v), format!("{id}: {summary}"), place.join(", "), advice));
    }
    Ok(found)
}

fn weight(v: &Value) -> Weight {
    let informational = v["affected"]
        .as_array()
        .into_iter()
        .flatten()
        .any(|a| a["database_specific"]["informational"].is_string());
    match v["database_specific"]["severity"].as_str() {
        _ if informational => Low,
        Some("CRITICAL" | "HIGH") => High,
        Some("LOW") => Low,
        _ => Medium,
    }
}

fn cargo(text: &str) -> Vec<Package> {
    let t: toml::Table = text.parse().unwrap_or_default();
    packages(&t)
        .filter(|p| p.get("source").and_then(|s| s.as_str()).is_some_and(|s| s.contains("crates.io-index")))
        .filter_map(|p| {
            Some(("crates.io", p.get("name")?.as_str()?.into(), p.get("version")?.as_str()?.into()))
        })
        .collect()
}

fn uv(text: &str) -> Vec<Package> {
    let t: toml::Table = text.parse().unwrap_or_default();
    packages(&t)
        .filter(|p| {
            let from = p.get("source").and_then(|s| s.get("registry")).and_then(|s| s.as_str());
            from.is_some_and(|s| s.contains("pypi.org"))
        })
        .filter_map(|p| Some(("PyPI", p.get("name")?.as_str()?.into(), p.get("version")?.as_str()?.into())))
        .collect()
}

fn packages(t: &toml::Table) -> impl Iterator<Item = &toml::Value> {
    t.get("package").and_then(|p| p.as_array()).into_iter().flatten()
}

fn npm(text: &str) -> Vec<Package> {
    let j: Value = serde_json::from_str(text).unwrap_or_default();
    j["packages"]
        .as_object()
        .into_iter()
        .flatten()
        .filter(|(_, p)| p["resolved"].as_str().is_some_and(|r| r.starts_with("https://registry.npmjs.org/")))
        .filter_map(|(at, p)| {
            let name = p["name"].as_str().or_else(|| at.rsplit("node_modules/").next())?;
            Some(("npm", name.to_owned(), p["version"].as_str()?.to_owned()))
        })
        .collect()
}

/// Reads the `packages:` part, whose keys look like `name@1.2.3:` or `'@scope/name@1.2.3':`.
fn pnpm(text: &str) -> Vec<Package> {
    text.lines()
        .skip_while(|l| *l != "packages:")
        .skip(1)
        .take_while(|l| l.is_empty() || l.starts_with(' '))
        .filter(|l| l.starts_with("  ") && !l.starts_with("   "))
        .filter_map(|l| {
            let key = l.trim().trim_end_matches(':').trim_matches('\'').trim_start_matches('/');
            let (name, version) = key.rsplit_once('@')?;
            let plain = version.starts_with(|c: char| c.is_ascii_digit()) && !name.is_empty();
            plain.then(|| ("npm", name.to_owned(), version.to_owned()))
        })
        .collect()
}

fn pip(text: &str) -> Vec<Package> {
    text.lines()
        .filter_map(|l| {
            let (name, version) = l.split(['#', ';']).next()?.split_once("==")?;
            let name = name.split('[').next()?.trim();
            Some(("PyPI", name.to_owned(), version.trim().to_owned()))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(e: &'static str, n: &str, v: &str) -> Package {
        (e, n.into(), v.into())
    }

    #[test]
    fn only_public_packages_are_named() {
        let t = "[[package]]\nname = \"own\"\nversion = \"1.0.0\"\n[[package]]\nname = \"serde\"\nversion = \"1.0.1\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n[[package]]\nname = \"inner\"\nversion = \"2.0.0\"\nsource = \"registry+https://crates.firm.example/index\"\n";
        assert_eq!(cargo(t), [p("crates.io", "serde", "1.0.1")]);
        let t = r#"{"packages":{"":{"version":"1.0.0"},"node_modules/a/node_modules/@b/c":{"version":"2.0.0","resolved":"https://registry.npmjs.org/x"},"node_modules/d":{"version":"3.0.0","resolved":"https://npm.firm.example/d"}}}"#;
        assert_eq!(npm(t), [p("npm", "@b/c", "2.0.0")]);
    }

    #[test]
    fn other_lock_files() {
        let t = "lockfileVersion: '9.0'\n\npackages:\n\n  '@a/b@1.2.3':\n    resolution: {}\n\n  c@4.5.6:\n    engines: {}\n  d@file:../d:\n    x: y\n\nsnapshots:\n\n  z@9.9.9: {}\n";
        assert_eq!(pnpm(t), [p("npm", "@a/b", "1.2.3"), p("npm", "c", "4.5.6")]);
        assert_eq!(pip("a[x]==1.0 # why\nb>=2\n"), [p("PyPI", "a", "1.0")]);
    }
}
