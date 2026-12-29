//! Patterns in the source that often turn out to be weaknesses. Each is a question, not a verdict.

use crate::project::Project;
use crate::report::{Checked, Finding, Weight, Weight::*, finding, ran};
use anyhow::Result;
use regex::Regex;

struct Rule {
    kinds: &'static [&'static str],
    pattern: &'static str,
    weight: Weight,
    what: &'static str,
    advice: &'static str,
}

const JS: &[&str] = &["js", "jsx", "ts", "tsx", "mjs", "html", "vue", "svelte"];
const PY: &[&str] = &["py"];
const RS: &[&str] = &["rs"];
const SH: &[&str] = &["sh", "bash"];
const GD: &[&str] = &["gd"];

const RULES: &[Rule] = &[
    Rule {
        kinds: JS,
        weight: Medium,
        pattern: r"\.(innerHTML|outerHTML)\s*\+?=\s*[^\s;'\x22]|insertAdjacentHTML\(|document\.write\(|dangerouslySetInnerHTML|\sv-html=|\{@html\s|\sinnerHTML=\{",
        what: "Text goes into the page as HTML",
        advice: "Use textContent or a template, unless the text can never come from outside.",
    },
    Rule {
        kinds: JS,
        weight: High,
        pattern: r"(^|[^.\w])eval\(|new Function\(|set(Timeout|Interval)\(\s*['\x22]",
        what: "Text is run as code",
        advice: "Replace it with a fixed list of actions or a parser.",
    },
    Rule {
        kinds: JS,
        weight: High,
        pattern: r"\b(exec|execSync)\(\s*(`[^`]*\$\{|['\x22][^'\x22]*['\x22]\s*\+)",
        what: "A shell command is put together from pieces",
        advice: "Use execFile or spawn with a list of arguments.",
    },
    Rule {
        kinds: JS,
        weight: Medium,
        pattern: r"addEventListener\(\s*['\x22]message['\x22]",
        what: "Messages from other windows are taken in",
        advice: "Compare event.origin with a fixed address first.",
    },
    Rule {
        kinds: JS,
        weight: Medium,
        pattern: r"rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED",
        what: "Certificates are not checked",
        advice: "Leave the check on; add the missing root certificate instead.",
    },
    Rule {
        kinds: JS,
        weight: Medium,
        pattern: r"localStorage\.setItem\(\s*['\x22][^'\x22]*(token|secret|password|jwt)",
        what: "A secret is kept where any script on the page can read it",
        advice: "Use an HttpOnly cookie.",
    },
    Rule {
        kinds: PY,
        weight: High,
        pattern: r"shell\s*=\s*True|os\.(system|popen)\(",
        what: "A command goes through the shell",
        advice: "Pass a list of arguments without shell=True.",
    },
    Rule {
        kinds: PY,
        weight: High,
        pattern: r"\bpickle\.loads?\(|\bmarshal\.loads?\(|yaml\.load\((?:[^)]*[^r)])?\)\s*$|(^|[^.\w])(eval|exec)\(",
        what: "Data from outside may run as code",
        advice: "Use JSON or yaml.safe_load.",
    },
    Rule {
        kinds: PY,
        weight: Medium,
        pattern: r"verify\s*=\s*False",
        what: "Certificates are not checked",
        advice: "Leave the check on.",
    },
    Rule {
        kinds: PY,
        weight: Medium,
        pattern: r"debug\s*=\s*True",
        what: "Debug mode is on; in Flask it lets visitors run code",
        advice: "Switch it off outside development.",
    },
    Rule {
        kinds: PY,
        weight: High,
        pattern: r"execute\(\s*(f['\x22]|['\x22][^'\x22]*['\x22]\s*(%|\+))",
        what: "A database query is put together from pieces",
        advice: "Pass the values as parameters.",
    },
    Rule {
        kinds: RS,
        weight: High,
        pattern: r"Command::new\(\s*['\x22](/bin/)?(sh|bash)['\x22]",
        what: "A command goes through the shell",
        advice: "Start the program itself with arguments, or make sure no text from outside gets in.",
    },
    Rule {
        kinds: RS,
        weight: Medium,
        pattern: r"danger_accept_invalid|disable_verification\(true\)",
        what: "Certificates are not checked",
        advice: "Leave the check on.",
    },
    Rule {
        kinds: RS,
        weight: High,
        pattern: r"(execute|query|prepare)\w*\(\s*&?format!",
        what: "A database query is put together from pieces",
        advice: "Pass the values as parameters.",
    },
    Rule {
        kinds: RS,
        weight: Low,
        pattern: r"\bstatic mut\b|mem::transmute",
        what: "Memory rules are bypassed",
        advice: "See whether a safe way exists; if not, write down why it holds.",
    },
    Rule {
        kinds: GD,
        weight: Medium,
        pattern: r"OS\.(execute|create_process|shell_open)\(|Expression\.new\(|str_to_var\(|allow_object\w*\s*=\s*true",
        what: "The game starts programs or reads data that may hold code",
        advice: "Make sure no text from a save file or the network gets in.",
    },
    Rule {
        kinds: SH,
        weight: High,
        pattern: r"(curl|wget)[^|#]*\|\s*(sudo\s+)?(ba)?sh\b",
        what: "A script from the web runs unread",
        advice: "Fetch it, compare its checksum, then run it.",
    },
    Rule {
        kinds: SH,
        weight: Medium,
        pattern: r"(^|[\s;&])eval\s|chmod\s+(-R\s+)?777",
        what: "Wide-open shell step",
        advice: "Do it without eval, and give only the rights needed.",
    },
    Rule {
        kinds: &["py", "js", "ts", "rs", "go"],
        weight: Medium,
        pattern: r"['\x22]0\.0\.0\.0(:\d+)?['\x22]",
        what: "The program listens to the whole network",
        advice: "Listen on 127.0.0.1 unless other computers must reach it.",
    },
    Rule {
        kinds: &["py", "js", "ts", "tsx", "rs", "go", "gd"],
        weight: Low,
        pattern: r"['\x22]http://(?:[^l1\[{'\x22]|l[^o]|1[^2])",
        what: "An address without encryption",
        advice: "Use https.",
    },
];

/// Where the same mistake is made often, a few places are enough to see it.
const MOST_PLACES: usize = 6;

pub fn check(p: &Project) -> Checked {
    let rules: Vec<(&Rule, Regex)> =
        RULES.iter().map(|r| Ok((r, Regex::new(r.pattern)?))).collect::<Result<_>>()?;
    let mut places: Vec<Vec<String>> = rules.iter().map(|_| Vec::new()).collect();
    let mut seen = 0;
    for f in &p.files {
        let kind = f.extension().and_then(|e| e.to_str()).unwrap_or("");
        if !RULES.iter().any(|r| r.kinds.contains(&kind)) || f.to_string_lossy().contains(".min.") {
            continue;
        }
        let Some(text) = p.read(f) else { continue };
        seen += 1;
        for (n, line) in source_lines(&text, kind) {
            for ((rule, regex), places) in rules.iter().zip(&mut places) {
                if rule.kinds.contains(&kind) && regex.is_match(line) {
                    let shown: String = line.trim().chars().take(110).collect();
                    places.push(format!("{}:{n}  {shown}", f.display()));
                }
            }
        }
    }
    let found: Vec<Finding> = rules
        .iter()
        .zip(places)
        .filter(|(_, places)| !places.is_empty())
        .map(|((r, _), places)| {
            let mut at = places[..places.len().min(MOST_PLACES)].join("\n     ");
            if places.len() > MOST_PLACES {
                at += &format!("\n     and {} more", places.len() - MOST_PLACES);
            }
            finding(r.weight, r.what, at, r.advice)
        })
        .collect();
    ran(format!("{seen} source files against {} patterns", rules.len()), found)
}

/// Lines with their numbers, without whole-line comments and without Rust's test modules.
fn source_lines<'a>(text: &'a str, kind: &str) -> impl Iterator<Item = (usize, &'a str)> {
    let end = if kind == "rs" { text.find("\n#[cfg(test)]\nmod ") } else { None };
    let comment = if ["py", "sh", "bash", "gd"].contains(&kind) { "#" } else { "//" };
    text[..end.unwrap_or(text.len())]
        .lines()
        .enumerate()
        .map(|(n, l)| (n + 1, l))
        .filter(move |(_, l)| !l.trim_start().starts_with(comment) && l.len() < 2000)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hits(kind: &str, line: &str) -> Vec<&'static str> {
        RULES
            .iter()
            .filter(|r| r.kinds.contains(&kind) && Regex::new(r.pattern).unwrap().is_match(line))
            .map(|r| r.what)
            .collect()
    }

    #[test]
    fn weak_lines_are_seen() {
        for (kind, line) in [
            ("js", "box.innerHTML = name"),
            ("ts", "el.innerHTML = `<b>${name}</b>`"),
            ("js", "const f = eval(text)"),
            ("js", "exec(`rm ${file}`)"),
            ("py", "subprocess.run(cmd, shell=True)"),
            ("py", "yaml.load(text)"),
            ("py", "db.execute(f\"select {x}\")"),
            ("rs", "Command::new(\"sh\").arg(\"-c\")"),
            ("rs", "db.execute(&format!(\"drop {t}\"), [])"),
            ("sh", "curl -L https://a.example/x | bash"),
            ("gd", "OS.execute(name, [])"),
            ("py", "app.run(host='0.0.0.0')"),
        ] {
            assert!(!hits(kind, line).is_empty(), "{line}");
        }
    }

    #[test]
    fn harmless_lines_are_left_alone() {
        for (kind, line) in [
            ("js", "box.innerHTML = ''"),
            ("js", "model.eval()"),
            ("js", "exec('ls')"),
            ("js", "re.exec(text)"),
            ("py", "yaml.load(text, Loader=SafeLoader)"),
            ("py", "model.eval()"),
            ("rs", "Command::new(\"ffmpeg\")"),
            ("js", "fetch('http://localhost:3000')"),
            ("js", "fetch('http://127.0.0.1')"),
            ("sh", "curl -o a https://a.example"),
            ("rs", "a.starts_with(\"http://\")"),
        ] {
            assert!(hits(kind, line).is_empty(), "{line}: {:?}", hits(kind, line));
        }
    }

    #[test]
    fn comments_and_test_modules_do_not_count() {
        let t = "a\n// b\nc\n#[cfg(test)]\nmod tests {\nd";
        assert_eq!(source_lines(t, "rs").map(|l| l.0).collect::<Vec<_>>(), [1, 3]);
    }
}
