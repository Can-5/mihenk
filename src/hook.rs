//! Remembers which projects a session of Claude Code works on, and asks for a check at its end.
//!
//! `note` runs before a tool is used and keeps how the project stood. It runs after the tool too,
//! since a new project only shows itself once its first file is there. `stop` runs when Claude wants
//! to finish. It asks once for each project that is new or was changed a good deal and has not been
//! checked since.

use crate::project::{Project, home, root_of};
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

/// Fewer changed files than this are a small fix.
const ENOUGH: usize = 5;

type Stand = BTreeMap<String, (u64, u64)>;

#[derive(Serialize, Deserialize, Default)]
struct Session {
    /// How each project stood when it was first seen.
    began: BTreeMap<PathBuf, Stand>,
    asked: Vec<PathBuf>,
}

fn session_file(call: &serde_json::Value) -> Result<PathBuf> {
    let id = call["session_id"].as_str().context("no session")?;
    anyhow::ensure!(id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-'), "odd session");
    Ok(crate::state_dir("sessions")?.join(format!("{id}.json")))
}

fn load<T: serde::de::DeserializeOwned + Default>(at: &Path) -> T {
    std::fs::read(at).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
}

fn save(at: &Path, what: &impl Serialize) -> Result<()> {
    // Hooks of one session may run at the same time.
    let mut f = tempfile::NamedTempFile::new_in(at.parent().context("no folder")?)?;
    serde_json::to_writer(&mut f, what)?;
    f.persist(at)?;
    Ok(())
}

fn checked_file(root: &Path) -> Result<PathBuf> {
    Ok(crate::state_dir("checked")?.join(crate::name_of(root) + ".json"))
}

/// Called after a check: the project counts as checked as it stands now.
pub fn checked(p: &Project) -> Result<()> {
    save(&checked_file(&p.root)?, &p.stand())
}

/// Folders and files that a tool call works on.
fn places(call: &serde_json::Value) -> Vec<PathBuf> {
    let input = &call["tool_input"];
    let cwd = PathBuf::from(call["cwd"].as_str().unwrap_or("/"));
    if let Some(f) = input["file_path"].as_str().or(input["notebook_path"].as_str()) {
        return vec![cwd.join(f)];
    }
    let mut all = vec![cwd.clone()];
    let command = input["command"].as_str().unwrap_or("");
    for part in command.split("cd ").skip(1).take(20) {
        if let Some(to) = first_word(part) {
            let to = match to.strip_prefix("~/").or(to.strip_prefix("$HOME/")) {
                Some(rest) => home().join(rest),
                None => PathBuf::from(to),
            };
            // A later cd starts where the one before it led.
            let from = all.last().cloned().unwrap_or_default();
            all.push(from.join(to));
        }
    }
    all
}

/// The first word of a shell line, with quotes and backslashes taken off.
fn first_word(s: &str) -> Option<String> {
    let (mut word, mut quote) = (String::new(), None);
    let mut letters = s.trim_start().chars();
    while let Some(c) = letters.next() {
        match (quote, c) {
            (Some(q), c) if c == q => quote = None,
            (None, '"' | '\'') => quote = Some(c),
            (None, '\\') => word.extend(letters.next()),
            (None, c) if c.is_whitespace() || ";&|)".contains(c) => break,
            (_, c) => word.push(c),
        }
    }
    (!word.is_empty()).then_some(word)
}

pub fn note(call: &serde_json::Value) -> Result<()> {
    let at = session_file(call)?;
    let mut s: Session = load(&at);
    let mut new = false;
    for place in places(call) {
        // A file about to be written, or a folder about to be made, does not exist yet.
        let Some(there) = place.ancestors().find(|a| a.is_dir()) else { continue };
        let there = there.canonicalize()?;
        let Some(root) = root_of(&there) else { continue };
        if let std::collections::btree_map::Entry::Vacant(e) = s.began.entry(root)
            && let Ok(p) = Project::open(e.key())
        {
            // A project whose every file is minutes old was begun in this session.
            let young = SystemTime::now() - Duration::from_secs(1800);
            let limit = young.duration_since(SystemTime::UNIX_EPOCH)?.as_millis() as u64;
            let stand = p.stand();
            let fresh = stand.values().all(|(_, t)| *t > limit);
            e.insert(if fresh { Stand::new() } else { stand });
            new = true;
        }
    }
    if new { save(&at, &s) } else { Ok(()) }
}

fn changes(a: &Stand, b: &Stand) -> usize {
    b.iter().filter(|(f, s)| a.get(*f) != Some(s)).count() + a.keys().filter(|f| !b.contains_key(*f)).count()
}

/// What to print: nothing, or a request to go on.
pub fn stop(call: &serde_json::Value) -> Result<Option<String>> {
    if call["stop_hook_active"] == true {
        return Ok(None);
    }
    let at = session_file(call)?;
    let mut s: Session = load(&at);
    let mut open = Vec::new();
    for (root, began) in &s.began {
        if s.asked.contains(root) {
            continue;
        }
        let Ok(p) = Project::open(root) else { continue };
        let now = p.stand();
        let last: Stand = load(&checked_file(root)?);
        let made = began.is_empty() && !now.is_empty();
        if (made || changes(began, &now) >= ENOUGH) && (last.is_empty() || changes(&last, &now) >= ENOUGH) {
            open.push(root.clone());
        }
    }
    if open.is_empty() {
        return Ok(None);
    }
    s.asked.extend(open.iter().cloned());
    save(&at, &s)?;
    let names: Vec<String> = open.iter().map(|r| r.display().to_string()).collect();
    let reason = format!(
        "Mihenk: these projects were made or changed a good deal in this session and have not been \
         checked a second time: {}. If the work on them is finished, use the skill \
         mihenk:second-look on each now. If it is not finished, or the user asked to leave it, \
         say so in one line and stop. This is asked once per project.",
        names.join(", ")
    );
    Ok(Some(serde_json::json!({"decision": "block", "reason": reason}).to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn places_of_a_command() {
        let c = json!({"cwd": "/w", "tool_input": {"command": "cd ~/a/\"b c\"/d; ls && cd e\\ f"}});
        let d = home().join("a/b c/d");
        assert_eq!(places(&c), [PathBuf::from("/w"), d.clone(), d.join("e f")]);
        let c = json!({"cwd": "/w", "tool_input": {"file_path": "x/y.rs"}});
        assert_eq!(places(&c), [PathBuf::from("/w/x/y.rs")]);
    }

    #[test]
    fn changes_count_new_changed_and_gone() {
        let s = |l: &[(&str, u64)]| l.iter().map(|(f, t)| (f.to_string(), (1, *t))).collect::<Stand>();
        assert_eq!(changes(&s(&[("a", 1), ("b", 1), ("c", 1)]), &s(&[("a", 1), ("b", 2), ("d", 1)])), 3);
    }
}
