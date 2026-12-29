//! Runs the program under test shut in: no home folder, no network, no way to change the real files.

use crate::project::home;
use anyhow::{Context, Result};
use std::ffi::OsStr;
use std::io::{Read, Seek};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

/// Tools under the home folder that builds need. `~/.cargo` itself stays out: it may hold a token.
const TOOLS: [&str; 9] = [
    ".cargo/bin",
    ".cargo/registry",
    ".cargo/git",
    ".rustup",
    ".local/bin",
    // Programs installed with npm are only linked from .local/bin.
    ".local/lib/node_modules",
    ".local/opt",
    ".local/share/uv",
    ".local/share/pnpm",
];

pub struct Ran {
    /// `None` when the time ran out.
    pub status: Option<ExitStatus>,
    pub output: String,
}

pub struct Shut {
    command: Command,
}

pub fn on_path(program: &str) -> Option<PathBuf> {
    std::env::split_paths(&std::env::var_os("PATH")?).map(|d| d.join(program)).find(|p| p.is_file())
}

impl Shut {
    pub fn new() -> Result<Self> {
        on_path("bwrap").context("bubblewrap (bwrap) is not installed")?;
        let mut c = Command::new("bwrap");
        c.args(["--die-with-parent", "--new-session", "--unshare-all", "--clearenv"]);
        c.args(["--ro-bind", "/", "/", "--dev", "/dev", "--proc", "/proc", "--tmpfs", "/tmp"]);
        for d in ["/run/user", "/home", "/var/home", "/root", "/mnt", "/media", "/run/media"] {
            let d = Path::new(d);
            if d.is_dir() && !d.is_symlink() {
                c.arg("--tmpfs").arg(d);
            }
        }
        let home = home();
        c.arg("--dir").arg(&home).arg("--setenv").arg("HOME").arg(&home);
        let mut path = std::ffi::OsString::new();
        for t in TOOLS {
            let t = home.join(t);
            c.arg("--ro-bind-try").arg(&t).arg(&t);
            if t.ends_with("bin") {
                path.push(&t);
                path.push(":");
            }
        }
        path.push("/usr/local/bin:/usr/bin:/bin");
        c.arg("--setenv").arg("PATH").arg(path);
        c.args(["--setenv", "LANG", "C.UTF-8", "--setenv", "CI", "1"]);
        Ok(Self { command: c })
    }

    pub fn write(mut self, real: &Path, inside: &Path) -> Self {
        self.command.arg("--bind").arg(real).arg(inside);
        self
    }

    pub fn read(mut self, real: &Path, inside: &Path) -> Self {
        self.command.arg("--ro-bind").arg(real).arg(inside);
        self
    }

    /// Shows a folder as if it could be written; the changes are thrown away.
    pub fn borrow(mut self, real: &Path, inside: &Path) -> Self {
        self.command.arg("--overlay-src").arg(real).arg("--tmp-overlay").arg(inside);
        self
    }

    pub fn set(mut self, name: &str, value: impl AsRef<OsStr>) -> Self {
        self.command.arg("--setenv").arg(name).arg(value);
        self
    }

    pub fn run<S: AsRef<OsStr>>(
        mut self,
        folder: &Path,
        line: impl IntoIterator<Item = S>,
        most: Duration,
    ) -> Result<Ran> {
        let mut out = tempfile::tempfile()?;
        let mut child = self
            .command
            .arg("--chdir")
            .arg(folder)
            .arg("--")
            .args(line)
            .stdin(Stdio::null())
            .stdout(out.try_clone()?)
            .stderr(out.try_clone()?)
            .spawn()?;
        let began = Instant::now();
        let status = loop {
            if let Some(s) = child.try_wait()? {
                break Some(s);
            }
            if began.elapsed() > most {
                // Everything inside shares one process space and ends with this one.
                child.kill()?;
                child.wait()?;
                break None;
            }
            std::thread::sleep(Duration::from_millis(5));
        };
        // Only the end matters, and a wild program may write without end.
        let length = out.stream_position()?.max(out.metadata()?.len());
        out.seek(std::io::SeekFrom::Start(length.saturating_sub(64 << 10)))?;
        let mut bytes = Vec::new();
        out.read_to_end(&mut bytes)?;
        Ok(Ran { status, output: String::from_utf8_lossy(&bytes).into_owned() })
    }
}

impl Ran {
    /// Whether the program was not there at all, which says nothing about the project.
    pub fn never_began(&self) -> bool {
        self.output.lines().any(|l| l.starts_with("bwrap: execvp "))
    }
}

pub fn tail(text: &str, lines: usize) -> String {
    let all: Vec<&str> = text.lines().filter(|l| !l.trim().is_empty()).collect();
    all[all.len().saturating_sub(lines)..]
        .iter()
        .map(|l| l.chars().take(240).collect::<String>())
        .collect::<Vec<_>>()
        .join("\n    ")
}
