//! Plants known mistakes and expects each to be found, and expects silence where there are none.

use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::path::Path;
use std::process::{Command, Stdio};

fn mihenk(state: &Path, arguments: &[&str], input: &str) -> (i32, String) {
    let mut c = Command::new(env!("CARGO_BIN_EXE_mihenk"))
        .args(arguments)
        .env("XDG_STATE_HOME", state)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // A call that is refused at once may be gone before it reads this.
    let _ = c.stdin.take().unwrap().write_all(input.as_bytes());
    let o = c.wait_with_output().unwrap();
    let text = String::from_utf8_lossy(&o.stdout).into_owned() + &String::from_utf8_lossy(&o.stderr);
    (o.status.code().unwrap(), text)
}

fn decode(s: &str) -> String {
    let (mut out, b) = (Vec::new(), s.as_bytes());
    let mut i = 0;
    while i < b.len() {
        let hex = (b[i] == b'%')
            .then(|| s.get(i + 1..i + 3).and_then(|h| u8::from_str_radix(h, 16).ok()))
            .flatten();
        out.push(hex.unwrap_or(b[i]));
        i += if hex.is_some() { 3 } else { 1 };
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Answers each request with what `page` makes of its path, Origin and Host.
fn serve(page: fn(&str, &str, &str) -> String) -> String {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = format!("http://{}", l.local_addr().unwrap());
    std::thread::spawn(move || {
        for s in l.incoming().flatten() {
            let mut lines = BufReader::new(&s).lines().map_while(Result::ok);
            let path = lines.next().unwrap_or_default().split(' ').nth(1).unwrap_or("/").to_owned();
            let (mut origin, mut host) = (String::new(), String::new());
            for h in lines.take_while(|l| !l.is_empty()) {
                let (n, v) = h.split_once(": ").unwrap_or_default();
                match n.to_lowercase().as_str() {
                    "origin" => origin = v.into(),
                    "host" => host = v.into(),
                    _ => {}
                }
            }
            let _ = (&s).write_all(page(&path, &origin, &host).as_bytes());
        }
    });
    address
}

fn answer(status: &str, headers: &str, body: &str) -> String {
    format!("HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n{headers}\r\n{body}", body.len())
}

fn weak(path: &str, origin: &str, _: &str) -> String {
    let (at, query) = path.split_once('?').unwrap_or((path, ""));
    let value = decode(query.split_once('=').map_or("", |q| q.1));
    let html = "Content-Type: text/html\r\n";
    match at {
        "/" => answer(
            "200 OK",
            &format!(
                "{html}Set-Cookie: id=1\r\nAccess-Control-Allow-Origin: {origin}\r\nAccess-Control-Allow-Credentials: true\r\n"
            ),
            r#"<a href="/item?id=1">x</a><a href="/go?to=/">y</a><a href="file?name=a">z</a><form action="/find"><input name="q"></form>"#,
        ),
        "/find" => answer("200 OK", html, &format!("<p>No match for {value}")),
        "/item" if value.contains('\'') => answer("500 Oops", html, "SQLITE_ERROR: near \"'\""),
        "/go" => answer("302 Found", &format!("Location: {value}\r\n"), ""),
        "/file" if value.contains("../etc/passwd") => answer("200 OK", "", "root:x:0:0:root:/root:/bin/sh"),
        "/.env" => answer("200 OK", "", "API_KEY=1"),
        "/.git/HEAD" => answer("200 OK", "", "ref: refs/heads/main"),
        _ => answer("404 Not Found", html, "no"),
    }
}

fn sound(path: &str, _: &str, host: &str) -> String {
    let headers = "Content-Type: text/html\r\nContent-Security-Policy: default-src 'self'; frame-ancestors 'none'\r\nX-Content-Type-Options: nosniff\r\nSet-Cookie: id=1; HttpOnly; SameSite=Lax\r\n";
    if !host.starts_with("127.0.0.1") {
        return answer("421 Misdirected Request", headers, "no");
    }
    let value = decode(path).replace('<', "&lt;").replace('"', "&quot;");
    answer("200 OK", headers, &format!("<a href='/?q=1'>x</a> root {value}"))
}

#[test]
fn every_planted_hole_of_a_site_is_found() {
    let t = tempfile::tempdir().unwrap();
    let (code, text) = mihenk(t.path(), &["web", &serve(weak)], "");
    assert_eq!(code, 1, "{text}");
    for hole in [
        "cross-site scripting",
        "SQL injection",
        "sends visitors to any address",
        "at /file?name=",
        "Settings with secrets",
        "The git repository",
        "[High] Any site in the browser may read",
        "Cookie id: scripts can read it",
        "Cookie id: other sites can use it",
        "any host name",
        "No Content-Security-Policy",
    ] {
        assert!(text.contains(hole), "missing: {hole}\n{text}");
    }
}

#[test]
fn a_sound_site_gets_no_findings() {
    let t = tempfile::tempdir().unwrap();
    let (code, text) = mihenk(t.path(), &["web", &serve(sound)], "");
    assert_eq!((code, text.contains("\n0 findings")), (0, true), "{text}");
}

fn write(root: &Path, files: &[(&str, &str)]) {
    for (f, text) in files {
        let at = root.join(f);
        std::fs::create_dir_all(at.parent().unwrap()).unwrap();
        std::fs::write(at, text).unwrap();
    }
}

#[test]
fn every_planted_mistake_of_a_project_is_found() {
    let t = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let app = t.path().join("app");
    // Put together here, so that this file itself holds no such line.
    let key = format!("key = \"AKIA{}\"\n", "Q3EGRZ7XW5TNKB2D");
    let home = std::env::var("HOME").unwrap();
    write(
        &app,
        &[
            (".git/x", ""),
            (".gitignore", "forgotten.txt\n/target\n"),
            ("forgotten.txt", "x"),
            (".env", "A=1\n"),
            ("notes.toml", &key),
            ("Cargo.toml", "[package]\nname = \"weakling\"\nversion = \"0.1.0\"\nedition = \"2021\"\n"),
            ("Cargo.lock", "version = 4\n\n[[package]]\nname = \"weakling\"\nversion = \"0.1.0\"\n"),
            (
                "src/main.rs",
                &format!(
                    "const _: &str = include_str!(\"../forgotten.txt\");\nfn main() {{\n    let a = std::env::args().nth(1).unwrap_or_default();\n    if a == \"--help\" {{ println!(\"weakling count <n>\"); return }}\n    let n: i32 = a.parse().unwrap();\n    println!(\"{{n}} {home}\");\n}}\n"
                ),
            ),
            ("ui/a.js", "box.innerHTML = name\n"),
            ("src-tauri/tauri.conf.json", "{\"app\":{\"security\":{\"csp\":null}}}"),
            ("src-tauri/capabilities/a.json", "{\"permissions\":[\"shell:allow-execute\"]}"),
        ],
    );
    let built = Command::new("cargo")
        .args(["build", "--release", "--quiet", "--offline"])
        .env("CARGO_TARGET_DIR", app.join("target"))
        .current_dir(&app)
        .status()
        .unwrap();
    assert!(built.success());
    std::fs::remove_dir_all(app.join(".git")).unwrap();
    let (code, text) =
        mihenk(t.path(), &["check", app.to_str().unwrap(), "--skip", "dependencies,semgrep"], "");
    assert_eq!(code, 1, "{text}");
    for mistake in [
        "cargo test fails in a clean copy",
        "usually holds secrets",
        "Possible secret in the files",
        "path of this home folder, so the user name, stands in a file",
        "The program holds the path of this home folder",
        "Text goes into the page as HTML",
        "no content security policy",
        "The page may start programs",
        "crashes on",
    ] {
        assert!(text.contains(mistake), "missing: {mistake}\n{text}");
    }
    assert!(!text.contains(&key[12..24]), "the report repeats the secret");
    let built = std::fs::read_dir(t.path().join("mihenk/built")).unwrap().flatten().next().unwrap();
    assert!(
        !built.path().join("target/debug/incremental").read_dir().is_ok_and(|mut d| d.next().is_some()),
        "the kept build is larger than needed"
    );
}

#[test]
fn the_hook_asks_once_and_not_after_a_check() {
    let t = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let (state, app) = (t.path().join("state"), t.path().join("app"));
    write(&app, &[(".git/x", ""), ("index.html", "<p>hi")]);
    let call = |session: &str, more: &str| {
        format!(
            r#"{{"session_id":"{session}","cwd":"/","tool_input":{{"file_path":"{}/index.html"}}{more}}}"#,
            app.display()
        )
    };
    let stop = |session: &str, more: &str| mihenk(&state, &["hook", "stop"], &call(session, more)).1;
    assert_eq!(stop("a", ""), "", "nothing was noted yet");
    mihenk(&state, &["hook", "note"], &call("a", ""));
    assert_eq!(stop("a", r#","stop_hook_active":true"#), "");
    assert!(stop("a", "").contains("\"block\""));
    assert_eq!(stop("a", ""), "", "asked twice");
    mihenk(&state, &["hook", "note"], &call("b", ""));
    let (_, text) = mihenk(&state, &["check", app.to_str().unwrap(), "--skip", "dependencies,semgrep"], "");
    assert!(text.contains("Mihenk report"), "{text}");
    assert_eq!(stop("b", ""), "", "asked after a check");
    let (code, _) = mihenk(&state, &["hook", "stop"], "not json");
    assert_eq!(code, 0, "a broken hook must not hold Claude up");
}

#[test]
fn wrong_calls_are_refused() {
    let t = tempfile::tempdir().unwrap();
    let home = std::env::var("HOME").unwrap();
    for a in [
        &["check"][..],
        &["check", "/"],
        &["check", &home],
        &["check", "/no/such"],
        &["check", "/tmp", "--only", "x"],
        &["web", "http://example.com"],
        &["x"],
        &[],
    ] {
        let (code, text) = mihenk(t.path(), a, "");
        assert_eq!(code, 2, "{a:?}: {text}");
    }
}
