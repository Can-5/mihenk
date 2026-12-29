//! The built programs themselves: protections of the compiler, and traces of the builder.

use crate::project::{Project, home};
use crate::report::{Checked, Finding, Weight::*, finding, ran, skipped};
use object::elf;
use object::read::elf::{FileHeader, ProgramHeader};
use std::path::{Path, PathBuf};

/// Programs and libraries in the places where build tools leave finished ones.
pub fn built(p: &Project) -> Vec<PathBuf> {
    let mut all = Vec::new();
    for d in ["target/release", "target/x86_64-unknown-linux-musl/release", "dist", "build", "bin"] {
        for e in std::fs::read_dir(p.root.join(d)).into_iter().flatten().flatten() {
            let at = e.path();
            if e.file_type().is_ok_and(|t| t.is_file()) && is_elf(&at) {
                all.push(at);
            }
        }
    }
    all.sort();
    all
}

pub fn is_elf(at: &Path) -> bool {
    use std::io::Read;
    let mut b = [0; 4];
    std::fs::File::open(at).and_then(|mut f| f.read_exact(&mut b)).is_ok() && b == *b"\x7fELF"
}

pub fn check(p: &Project) -> Checked {
    let all = built(p);
    if all.is_empty() {
        return skipped("no finished build; make a release build first");
    }
    let mut found = Vec::new();
    for at in &all {
        let name = at.strip_prefix(&p.root).unwrap_or(at).display().to_string();
        let data = std::fs::read(at)?;
        found.extend(protections(&data, &name));
        let mine = home();
        let mine = mine.as_os_str().as_encoded_bytes();
        if mine.len() > 6 && data.windows(mine.len()).any(|w| w == mine) {
            found.push(finding(
                Medium,
                "The program holds the path of this home folder, so the user name",
                &name,
                "In Rust, build with --remap-path-prefix; elsewhere, strip debug information.",
            ));
        }
        // Old builds tell nothing about the present source.
        let when = |f: &Path| f.metadata().and_then(|m| m.modified()).ok();
        let sources = ["rs", "c", "cpp", "go", "ts", "tsx"];
        let newer = p.files.iter().any(|f| {
            f.extension().and_then(|e| e.to_str()).is_some_and(|e| sources.contains(&e))
                && when(&p.root.join(f)) > when(at)
        });
        if newer {
            found.push(finding(
                Low,
                "The build is older than the source",
                &name,
                "Build again before handing it on.",
            ));
        }
    }
    ran(format!("{} built file(s)", all.len()), found)
}

fn protections(data: &[u8], name: &str) -> Vec<Finding> {
    let Ok(header) = elf::FileHeader64::<object::Endianness>::parse(data) else { return Vec::new() };
    let Ok(e) = header.endian() else { return Vec::new() };
    let Ok(parts) = header.program_headers(e, data) else { return Vec::new() };
    let mut found = Vec::new();
    if header.e_type(e) == elf::ET_EXEC {
        found.push(finding(
            Medium,
            "The program always sits at the same place in memory (no PIE)",
            name,
            "Build it position-independent.",
        ));
    }
    let stack = parts.iter().find(|h| h.p_type(e) == elf::PT_GNU_STACK);
    if stack.is_none_or(|h| h.p_flags(e).0 & elf::PF_X.0 != 0) {
        found.push(finding(High, "The stack can hold code", name, "Link with -z noexecstack."));
    }
    if parts.iter().any(|h| h.p_type(e) == elf::PT_LOAD && h.p_flags(e).0 & 3 == 3) {
        found.push(finding(
            Medium,
            "Some memory can be written and run at once",
            name,
            "Find the object file or linker script that asks for it.",
        ));
    }
    if !parts.iter().any(|h| h.p_type(e) == elf::PT_GNU_RELRO) {
        found.push(finding(
            Low,
            "The tables of the linker stay writable (no RELRO)",
            name,
            "Link with -z relro -z now.",
        ));
    }
    found
}
