# Mihenk

- `src/check/*`: one file per check, listed in `check/mod.rs`. `project.rs`: which files belong to a project. `shut.rs`: the sandbox. `hook.rs`: when Claude Code is asked for a check. `report.rs`: findings and text. `skills/`, `agents/`, `hooks/`: the plugin.
- Tests: `cargo test`. `tests/planted.rs` plants mistakes and expects each to be found. A new check needs a planted mistake and a sound counterpart.
- `cargo clippy --all-targets -- -D warnings`. Package: `tools/package.sh`.
- A check that could not run is `Skipped` or `Failed`, never an empty list of findings.
- `web` must refuse every host that is not a loopback address, and must send GET only.
- Only names of packages from public registries may be sent to osv.dev; a test covers it.
- The hook must be quick, ask once per project and session, and let Claude go on when it breaks.
- README in Turkish, code and reports in English.
