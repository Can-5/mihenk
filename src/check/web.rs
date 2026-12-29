//! Attacks a web program that runs on this computer. Reads only: it sends GET and never submits.

use crate::report::{Checked, Finding, Weight::*, finding, ran};
use anyhow::{Context, Result, bail, ensure};
use regex::Regex;
use std::collections::{BTreeSet, VecDeque};
use std::net::ToSocketAddrs;
use std::time::Duration;

const MOST_PAGES: usize = 40;
const MARK: &str = "mihenk7q";
const STRANGER: &str = "https://stranger.example";

struct Answer {
    status: u16,
    headers: Vec<(String, String)>,
    body: String,
}

impl Answer {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers.iter().find(|(n, _)| n == name).map(|(_, v)| v.as_str())
    }

    fn html(&self) -> bool {
        self.header("content-type").is_some_and(|t| t.contains("html"))
    }
}

struct Site {
    agent: ureq::Agent,
    /// Scheme, host and port, without a slash at the end.
    base: String,
}

impl Site {
    fn get(&self, path: &str, extra: &[(&str, &str)]) -> Result<Answer> {
        let mut r = self.agent.get(format!("{}{path}", self.base));
        for (n, v) in extra {
            r = r.header(*n, *v);
        }
        let mut a = r.call()?;
        let headers = a
            .headers()
            .iter()
            .map(|(n, v)| (n.as_str().to_lowercase(), String::from_utf8_lossy(v.as_bytes()).into_owned()))
            .collect();
        let status = a.status().as_u16();
        let bytes = a.body_mut().with_config().limit(2 << 20).read_to_vec().unwrap_or_default();
        Ok(Answer { status, headers, body: String::from_utf8_lossy(&bytes).into_owned() })
    }
}

/// Splits an address, and refuses every host that is not this computer.
fn own(address: &str) -> Result<(String, u16, String)> {
    let rest = address.strip_prefix("http://").context("give an address that starts with http://")?;
    let (host, path) = rest.split_once('/').map_or((rest, String::new()), |(h, p)| (h, p.to_owned()));
    ensure!(!host.contains('@'), "an address with a name in it");
    let (name, port) = match host.rsplit_once(':') {
        Some((n, p)) if !p.contains(']') => (n, p.parse().context("odd port")?),
        _ => (host, 80),
    };
    let all: Vec<_> = (name.trim_matches(['[', ']']), port)
        .to_socket_addrs()
        .with_context(|| format!("{name} is unknown"))?
        .collect();
    if all.is_empty() || !all.iter().all(|a| a.ip().is_loopback()) {
        bail!("{name} is not this computer. Mihenk only attacks programs that run here.");
    }
    Ok((format!("http://{host}"), port, format!("/{path}")))
}

pub fn check(address: &str) -> Checked {
    let (base, port, start) = own(address)?;
    let agent = ureq::Agent::config_builder()
        .http_status_as_error(false)
        .max_redirects(0)
        .proxy(None)
        .timeout_global(Some(Duration::from_secs(8)))
        .build()
        .into();
    let site = Site { agent, base };
    let first = site.get(&start, &[]).with_context(|| format!("{address} does not answer"))?;
    let mut found = headers(&first, &start);
    found.extend(network(port));
    found.extend(strangers(&site, &start, &first)?);
    found.extend(files(&site)?);
    let (pages, questions) = crawl(&site, &start);
    found.extend(questions_asked(&site, &questions));
    ran(format!("{} page(s), {} parameter(s)", pages, questions.len()), found)
}

fn headers(a: &Answer, place: &str) -> Vec<Finding> {
    let mut found = Vec::new();
    let policy = a.header("content-security-policy").unwrap_or("");
    if a.html() && policy.is_empty() && !a.body.contains("Content-Security-Policy") {
        found.push(finding(
            Low,
            "No Content-Security-Policy",
            place,
            "Send one, at least \"default-src 'self'\".",
        ));
    }
    if a.html() && a.header("x-frame-options").is_none() && !policy.contains("frame-ancestors") {
        found.push(finding(
            Low,
            "Other sites can show this one in a frame",
            place,
            "Send \"frame-ancestors 'none'\" or X-Frame-Options.",
        ));
    }
    if a.header("x-content-type-options").is_none() {
        found.push(finding(Low, "No X-Content-Type-Options", place, "Send \"nosniff\"."));
    }
    for (_, c) in a.headers.iter().filter(|(n, _)| n == "set-cookie") {
        let low = c.to_lowercase();
        let name = c.split('=').next().unwrap_or("?");
        for (flag, risk) in [("httponly", "scripts can read it"), ("samesite", "other sites can use it")] {
            if !low.contains(flag) {
                found.push(finding(
                    Medium,
                    format!("Cookie {name}: {risk}"),
                    place,
                    format!("Set {flag} on it."),
                ));
            }
        }
    }
    found
}

/// Whether the port is open to other computers too.
fn network(port: u16) -> Option<Finding> {
    let open = ["/proc/net/tcp", "/proc/net/tcp6"].iter().any(|f| {
        std::fs::read_to_string(f).unwrap_or_default().lines().skip(1).any(|l| {
            let mut c = l.split_whitespace().skip(1);
            let (own, state) = (c.next().unwrap_or(""), c.nth(1).unwrap_or(""));
            let (ip, p) = own.split_once(':').unwrap_or(("1", ""));
            state == "0A" && p == format!("{port:04X}") && ip.chars().all(|c| c == '0')
        })
    });
    open.then(|| {
        finding(
            Medium,
            "Other computers in the network can reach the program",
            format!("port {port}"),
            "Listen on 127.0.0.1 unless they should.",
        )
    })
}

fn strangers(site: &Site, start: &str, first: &Answer) -> Result<Vec<Finding>> {
    let mut found = Vec::new();
    let a = site.get(start, &[("Origin", STRANGER)])?;
    let allowed = a.header("access-control-allow-origin").unwrap_or("");
    if allowed == STRANGER {
        let with = a.header("access-control-allow-credentials") == Some("true");
        let weight = if with { High } else { Medium };
        found.push(finding(
            weight,
            "Any site in the browser may read the answers",
            start,
            "Compare Origin with a fixed list.",
        ));
    } else if allowed == "*" {
        found.push(finding(
            Low,
            "Any site in the browser may read the answers (*)",
            start,
            "Fine for public data only.",
        ));
    }
    // A web page can point its own name at this computer and so talk to local programs.
    let a = site.get(start, &[("Host", "stranger.example")])?;
    if first.status == 200 && a.status == 200 && a.body == first.body {
        found.push(finding(
            Low,
            "The program answers under any host name",
            start,
            "A program for this computer only should refuse other names in Host, against DNS rebinding.",
        ));
    }
    Ok(found)
}

fn files(site: &Site) -> Result<Vec<Finding>> {
    let mut found = Vec::new();
    let tests: [(&str, &str, &str); 9] = [
        ("/.env", r"(?m)^[A-Z_]+=", "Settings with secrets can be fetched"),
        ("/.git/HEAD", r"^ref: refs/", "The git repository can be fetched"),
        ("/.git/config", r"\[core\]", "The git repository can be fetched"),
        ("/package.json", r#""(dependencies|scripts)""#, "Files of the source can be fetched"),
        ("/../../../../../../../../etc/passwd", "root:.*:0:0:", "Any file on the computer can be fetched"),
        (
            "/..%2f..%2f..%2f..%2f..%2f..%2f..%2f..%2fetc%2fpasswd",
            "root:.*:0:0:",
            "Any file on the computer can be fetched",
        ),
        (
            "/%2e%2e/%2e%2e/%2e%2e/%2e%2e/%2e%2e/%2e%2e/%2e%2e/etc/passwd",
            "root:.*:0:0:",
            "Any file on the computer can be fetched",
        ),
        ("//etc/passwd", "root:.*:0:0:", "Any file on the computer can be fetched"),
        ("/%ff%00mihenk", TRACES, "Errors show the inside of the program"),
    ];
    let mut told = BTreeSet::new();
    for (path, sign, what) in tests {
        // An address that the client refuses to send cannot hurt the server.
        let Ok(a) = site.get(path, &[]) else { continue };
        let wanted = path.contains("mihenk") || (a.status == 200 && !a.html());
        if wanted && Regex::new(sign)?.is_match(&a.body) && told.insert(what) {
            let weight = if path.contains("mihenk") { Low } else { High };
            found.push(finding(
                weight,
                what,
                path,
                "Serve one folder that holds only public files, and compare the resolved path with it.",
            ));
        }
    }
    Ok(found)
}

const TRACES: &str = r"Traceback \(most recent|node_modules/|at \S+ \(/|panicked at|SQLSTATE|SQLITE_ERROR|syntax error at or near|You have an error in your SQL";

/// Visits pages of the site and gathers addresses with parameters: (path, name, whole query).
fn crawl(site: &Site, start: &str) -> (usize, Vec<(String, String)>) {
    let link = Regex::new(r#"(?i)(?:href|src|action)\s*=\s*["']([^"'#]+)"#).expect("a pattern");
    let form = Regex::new(r"(?is)<form\b([^>]*)>(.*?)</form>").expect("a pattern");
    let field = Regex::new(r#"(?i)\bname\s*=\s*["']([^"']+)"#).expect("a pattern");
    let action = Regex::new(r#"(?i)\baction\s*=\s*["']([^"']*)"#).expect("a pattern");
    let mut wait = VecDeque::from([start.to_owned()]);
    let mut seen = BTreeSet::from([start.split('?').next().unwrap_or("/").to_owned()]);
    let mut questions = BTreeSet::new();
    let mut pages = 0;
    while let Some(path) = wait.pop_front().filter(|_| pages < MOST_PAGES) {
        let bare = path.split('?').next().unwrap_or("/").to_owned();
        for pair in path.split_once('?').map_or("", |q| q.1).split('&').filter(|p| !p.is_empty()) {
            questions.insert((bare.clone(), pair.split('=').next().unwrap_or("").to_owned()));
        }
        let Ok(a) = site.get(&path, &[]) else { continue };
        pages += 1;
        if let Some(to) = a.header("location").and_then(|l| inside(site, &bare, l))
            && seen.insert(to.split('?').next().unwrap_or("").to_owned())
        {
            wait.push_back(to);
        }
        if !a.html() {
            continue;
        }
        for f in form.captures_iter(&a.body).filter(|f| !f[1].to_lowercase().contains("post")) {
            let to = action.captures(&f[1]).and_then(|c| inside(site, &bare, &c[1])).unwrap_or(bare.clone());
            let to = to.split('?').next().unwrap_or("/").to_owned();
            questions.extend(field.captures_iter(&f[2]).map(|n| (to.clone(), n[1].to_owned())));
        }
        for l in link.captures_iter(&a.body) {
            let Some(to) = inside(site, &bare, &l[1].replace("&amp;", "&")) else { continue };
            // Even a plain link may do something on a careless site.
            let acts = ["logout", "delete", "remove", "signout", "cikis", "sil"];
            let bare = to.split('?').next().unwrap_or("").to_owned();
            if !acts.iter().any(|w| to.to_lowercase().contains(w))
                && (seen.insert(bare) || to.contains('?'))
                && wait.len() < 200
            {
                wait.push_back(to);
            }
        }
    }
    (pages, questions.into_iter().take(60).collect())
}

/// The path of a link when it stays on this site.
fn inside(site: &Site, page: &str, link: &str) -> Option<String> {
    let link = link.trim();
    if let Some(rest) = link.strip_prefix(&site.base) {
        return match rest.chars().next() {
            Some('/') => Some(rest.into()),
            None | Some('?') => Some(format!("/{rest}")),
            // The base is only the beginning of another address, e.g. of a longer port.
            Some(_) => None,
        };
    }
    if link.starts_with("//") || link.split(['/', '?']).next().unwrap_or("").contains(':') {
        return None;
    }
    if link.starts_with('/') {
        return Some(link.into());
    }
    if link.starts_with('?') {
        return Some(format!("{page}{link}"));
    }
    let folder = page.rsplit_once('/').map_or("", |(f, _)| f);
    Some(format!("{folder}/{}", link.trim_start_matches("./")))
}

fn questions_asked(site: &Site, all: &[(String, String)]) -> Vec<Finding> {
    let traces = Regex::new(TRACES).expect("a pattern");
    let mut found = Vec::new();
    for (path, name) in all {
        let place = format!("{path}?{name}=");
        let ask = |value: &str| site.get(&format!("{path}?{name}={value}"), &[]).ok();
        // "><mihenk7q> comes back as it is only when nothing makes it harmless.
        if ask(&format!("%22%3E%3C{MARK}%3E"))
            .is_some_and(|a| a.html() && a.body.contains(&format!("<{MARK}>")))
        {
            found.push(finding(
                High,
                "A visitor's text becomes part of the page (cross-site scripting)",
                &place,
                "Escape it where it is written into the HTML.",
            ));
        }
        if let Some(a) = ask("%27%22%60%3B--").filter(|a| traces.is_match(&a.body)) {
            let what = if a.body.to_lowercase().contains("sql") {
                "A quote breaks the database query (SQL injection)"
            } else {
                "A quote breaks the program, and the error shows its inside"
            };
            found.push(finding(
                High,
                what,
                &place,
                "Pass values as parameters, and show visitors a plain message.",
            ));
        }
        if ask("..%2F..%2F..%2F..%2F..%2F..%2F..%2F..%2Fetc%2Fpasswd")
            .is_some_and(|a| a.body.contains("root:x:0:0:"))
        {
            found.push(finding(
                High,
                "Any file on the computer can be fetched",
                &place,
                "Compare the resolved path with the one folder that is allowed.",
            ));
        }
        if ask("https%3A%2F%2Fstranger.example%2F")
            .is_some_and(|a| a.header("location").is_some_and(|l| l.starts_with(STRANGER)))
        {
            found.push(finding(
                Medium,
                "The site sends visitors to any address it is given",
                &place,
                "Allow only paths of the site itself.",
            ));
        }
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_this_computer() {
        for a in [
            "http://example.com",
            "http://192.168.1.1/",
            "http://127.0.0.1@8.8.8.8/",
            "https://localhost",
            "http://0.0.0.0:80",
            "file:///etc",
        ] {
            assert!(own(a).is_err(), "{a}");
        }
        assert_eq!(
            own("http://127.0.0.1:81/a?b").unwrap(),
            ("http://127.0.0.1:81".into(), 81, "/a?b".into())
        );
    }

    #[test]
    fn links_stay_inside() {
        let s = Site { agent: ureq::Agent::new_with_defaults(), base: "http://127.0.0.1:1".into() };
        let i = |l| inside(&s, "/a/b", l);
        assert_eq!(i("c?d=1").as_deref(), Some("/a/c?d=1"));
        assert_eq!(i("?d").as_deref(), Some("/a/b?d"));
        assert_eq!(i("http://127.0.0.1:1/x").as_deref(), Some("/x"));
        for out in ["http://127.0.0.1:12/x", "//x.example", "mailto:a@b", "javascript:1", "https://x.example"]
        {
            assert_eq!(i(out), None, "{out}");
        }
    }
}
