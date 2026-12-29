//! One file for each way of looking at a program.

pub mod binary;
pub mod code;
pub mod dependencies;
pub mod fresh;
pub mod hostile;
pub mod secrets;
pub mod semgrep;
pub mod tauri;
pub mod web;

use crate::project::Project;
use crate::report::Checked;

pub type Check = fn(&Project) -> Checked;

pub const ALL: [(&str, Check); 8] = [
    ("fresh", fresh::check),
    ("secrets", secrets::check),
    ("dependencies", dependencies::check),
    ("code", code::check),
    ("semgrep", semgrep::check),
    ("tauri", tauri::check),
    ("binary", binary::check),
    ("hostile", hostile::check),
];
