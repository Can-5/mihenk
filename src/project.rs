//! Where a project begins, which files belong to it, and how they stood.

use anyhow::{Context, Result, ensure};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

const SIGNS: [&str; 8] = [
    "Cargo.toml",
    "package.json",
    "pyproject.toml",
    "requirements.txt",
    "project.godot",
    "go.mod",
    "CMakeLists.txt",
    "index.html",
];
/// A folder with more files than this is not one project.
const MOST: usize = 20_000;

pub struct Project {
    pub root: PathBuf,
    /// Files that belong to the project, relative to the root. What git ignores is left out.
    pub files: Vec<PathBuf>,
}

pub fn home() -> PathBuf {
    std::env::var_os("HOME").map(PathBuf::from).unwrap_or_else(|| "/".into())
}

impl Project {
    pub fn open(at: &Path) -> Result<Self> {
        let root = at.canonicalize().with_context(|| format!("{} not found", at.display()))?;
        ensure!(root.is_dir(), "{} is not a folder", root.display());
        ensure!(!home().starts_with(&root), "{} is not one project", root.display());
        let mut files = Vec::new();
        // Rules of a folder above belong to another project.
        let walk = ignore::WalkBuilder::new(&root)
            .hidden(false)
            .parents(false)
            .require_git(false)
            .filter_entry(|e| {
                let skip = [".git", "node_modules", "target", ".godot", ".venv", "__pycache__"];
                !(e.file_type().is_some_and(|t| t.is_dir()) && skip.iter().any(|s| e.file_name() == *s))
            })
            .build();
        for e in walk.flatten().filter(|e| e.file_type().is_some_and(|t| !t.is_dir())) {
            files.push(e.path().strip_prefix(&root)?.to_path_buf());
            ensure!(files.len() <= MOST, "{} holds over {MOST} files", root.display());
        }
        files.sort();
        Ok(Self { root, files })
    }

    pub fn named<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a PathBuf> {
        self.files.iter().filter(move |f| f.file_name().is_some_and(|n| n == name))
    }

    pub fn has(&self, name: &str) -> bool {
        self.root.join(name).is_file()
    }

    pub fn read(&self, file: &Path) -> Option<String> {
        let p = self.root.join(file);
        // Links may lead anywhere; long files are data, not source.
        let m = p.symlink_metadata().ok()?;
        (m.is_file() && m.len() < 2 << 20).then(|| std::fs::read_to_string(p).ok()).flatten()
    }

    /// Size and time of each file that a person would call source.
    pub fn stand(&self) -> BTreeMap<String, (u64, u64)> {
        self.files
            .iter()
            .filter(|f| is_source(f))
            .filter_map(|f| {
                let m = self.root.join(f).symlink_metadata().ok()?;
                let t = m.modified().ok()?.duration_since(UNIX_EPOCH).ok()?.as_millis() as u64;
                Some((f.to_string_lossy().into_owned(), (m.len(), t)))
            })
            .collect()
    }
}

fn is_source(f: &Path) -> bool {
    let kinds = [
        "rs", "ts", "tsx", "js", "jsx", "mjs", "py", "gd", "c", "h", "cpp", "hpp", "go", "java", "kt",
        "html", "css", "vue", "svelte", "sh", "toml", "json", "godot", "tscn",
    ];
    f.extension().and_then(|e| e.to_str()).is_some_and(|e| kinds.contains(&e))
}

/// The project that a file or folder belongs to: the outermost folder with a sign of a project,
/// not going above a git repository or the home folder.
pub fn root_of(at: &Path) -> Option<PathBuf> {
    let home = home();
    let mut found = None;
    for d in at.ancestors().filter(|d| d.is_dir()) {
        if home.starts_with(d) || d == Path::new("/tmp") {
            break;
        }
        if SIGNS.iter().any(|s| d.join(s).is_file()) {
            found = Some(d.to_path_buf());
        }
        if d.join(".git").exists() {
            break;
        }
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_root_is_the_repository_not_its_parts() {
        let t = tempfile::tempdir().unwrap();
        let app = t.path().join("app");
        std::fs::create_dir_all(app.join("ui/src")).unwrap();
        std::fs::create_dir(app.join(".git")).unwrap();
        for f in ["package.json", "app/Cargo.toml", "app/ui/package.json", "app/ui/src/a.ts"] {
            std::fs::write(t.path().join(f), "").unwrap();
        }
        assert_eq!(root_of(&app.join("ui/src/a.ts")), Some(app));
        assert_eq!(root_of(Path::new("/etc/passwd")), None);
        assert_eq!(root_of(&home()), None);
    }

    #[test]
    fn the_home_folder_is_not_a_project() {
        assert!(Project::open(&home()).is_err());
        assert!(Project::open(Path::new("/")).is_err());
    }
}
