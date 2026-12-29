//! Calls a command-line program with arguments that nobody expects, and looks for crashes and hangs.

use crate::check::binary;
use crate::project::Project;
use crate::report::{Checked, Finding, Weight::*, finding, ran, skipped};
use crate::shut::{Ran, Shut, tail};
use anyhow::Result;
use std::ffi::OsString;
use std::os::unix::ffi::OsStringExt;
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

const MOST: Duration = Duration::from_secs(4);
/// Libraries of programs with a window: those need a screen, and Seyir to look at it.
const WINDOWED: [&str; 6] = ["libgtk", "libwebkit", "libQt", "libSDL", "libwayland-client", "libX11"];

pub fn check(p: &Project) -> Checked {
    let programs: Vec<PathBuf> = binary::built(p)
        .into_iter()
        .filter(|b| !b.extension().is_some_and(|e| e == "so" || e == "a" || e == "o"))
        .filter(|b| {
            let data = std::fs::read(b).unwrap_or_default();
            !WINDOWED.iter().any(|w| data.windows(w.len()).any(|d| d == w.as_bytes()))
        })
        .take(4)
        .collect();
    if programs.is_empty() {
        return skipped("no built command-line program; play windowed ones with Seyir instead");
    }
    let mut found = Vec::new();
    let mut tried = 0;
    for b in &programs {
        let name = b.strip_prefix(&p.root).unwrap_or(b).display().to_string();
        let words = words(b)?;
        let all = attacks(&words);
        tried += all.len();
        let results: Vec<Result<Ran>> = std::thread::scope(|s| {
            let parts: Vec<_> = all
                .chunks(all.len().div_ceil(8))
                .map(|some| s.spawn(move || some.iter().map(|a| call(b, a)).collect::<Vec<_>>()))
                .collect();
            parts.into_iter().flat_map(|h| h.join().expect("a call")).collect()
        });
        let (mut crashes, mut hangs) = (Vec::new(), Vec::new());
        for (a, r) in all.iter().zip(results) {
            let r = r?;
            match kind(&r) {
                Some(why) => crashes.push(format!("{}\n    {why}: {}", show(a), tail(&r.output, 3))),
                None if r.status.is_none() => hangs.push(show(a)),
                None => {}
            }
        }
        found.extend(tell(&name, crashes, hangs, all.len()));
    }
    ran(format!("{tried} odd calls of {} program(s)", programs.len()), found)
}

fn tell(name: &str, crashes: Vec<String>, hangs: Vec<String>, all: usize) -> Vec<Finding> {
    let mut found = Vec::new();
    if !crashes.is_empty() {
        let what = format!("{name} crashes on {} odd call(s)", crashes.len());
        let at = crashes.into_iter().take(4).collect::<Vec<_>>().join("\n     ");
        found.push(finding(Medium, what, at, "Answer bad input with a message and an exit code."));
    }
    // A server or a program that waits for something goes on whatever it is told.
    if !hangs.is_empty() && hangs.len() * 2 < all {
        let what = format!("{name} does not end on {} odd call(s)", hangs.len());
        let at = hangs.into_iter().take(4).collect::<Vec<_>>().join("\n     ");
        found.push(finding(Low, what, at, "See whether it waits on purpose."));
    }
    found
}

fn call(program: &Path, arguments: &[OsString]) -> Result<Ran> {
    let inside = Path::new("/tmp/program");
    let line = std::iter::once(inside.as_os_str().to_owned()).chain(arguments.iter().cloned());
    Shut::new()?.read(program, inside).run(Path::new("/tmp"), line, MOST)
}

fn kind(r: &Ran) -> Option<&'static str> {
    let s = r.status?;
    // bwrap passes a death by signal on as 128 plus its number.
    match s.code().or(s.signal().map(|n| 128 + n))? {
        132 | 134 | 135 | 136 | 139 => Some("killed by a signal"),
        101 if r.output.contains("panicked at") => Some("panic"),
        1 if r.output.contains("Traceback (most recent call last)") => Some("exception"),
        _ => None,
    }
}

/// Subcommands and options that the program names in its own help.
fn words(program: &Path) -> Result<Vec<String>> {
    let help = call(program, &["--help".into()])?.output;
    let mut all: Vec<String> = Vec::new();
    for line in help.lines() {
        let line = line.trim_start();
        for w in line.split([' ', ',', '=', '[', ']', '<', '>', '|']).filter(|w| w.len() > 2) {
            let option = w.starts_with("--") && w[2..].chars().all(|c| c.is_ascii_alphanumeric() || c == '-');
            if option && !all.iter().any(|a| a == w) {
                all.push(w.to_owned());
            }
        }
        // "  name   what it does", or "program name <argument>".
        let mut parts = line.split_whitespace();
        let first = parts.next().unwrap_or("");
        let own = program.file_name().is_some_and(|n| n == first);
        let word = if own { parts.next().unwrap_or("") } else { first };
        let plain = word.len() > 1 && word.chars().all(|c| c.is_ascii_lowercase() || c == '-' || c == '_');
        if plain && (own || line[first.len()..].starts_with("  ")) && !all.iter().any(|a| a == word) {
            all.push(word.to_owned());
        }
    }
    all.truncate(24);
    Ok(all)
}

fn attacks(words: &[String]) -> Vec<Vec<OsString>> {
    let odd: Vec<OsString> = vec![
        "".into(),
        "-".into(),
        "--".into(),
        "/".into(),
        "/no/such/file".into(),
        "/dev/null".into(),
        "/dev/zero".into(),
        "/etc/passwd".into(),
        "-1".into(),
        "99999999999999999999".into(),
        "NaN".into(),
        "%s%s%n".into(),
        "a\nb".into(),
        "İ🦊\u{202e}".into(),
        "../../../../etc/shadow".into(),
        "x".repeat(100_000).into(),
        OsString::from_vec(vec![0xff, 0xfe, b'a']),
    ];
    let mut all: Vec<Vec<OsString>> = vec![vec![]];
    all.extend(odd.iter().map(|o| vec![o.clone()]));
    all.push(vec!["a".into(); 5000]);
    for w in words {
        all.push(vec![w.into()]);
        all.extend(odd.iter().map(|o| vec![w.into(), o.clone()]));
    }
    all
}

fn show(a: &[OsString]) -> String {
    if a.is_empty() {
        return "(no arguments)".into();
    }
    let s = a.iter().take(3).map(|a| format!("{a:?}")).collect::<Vec<_>>().join(" ");
    if s.chars().count() > 100 { s.chars().take(100).collect::<String>() + "…" } else { s }
}
