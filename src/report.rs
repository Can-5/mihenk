//! What a check found, and how it is told.

use serde::Serialize;
use std::fmt::Write;

#[derive(Serialize, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
#[serde(rename_all = "lowercase")]
pub enum Weight {
    High,
    Medium,
    Low,
}

#[derive(Serialize, Debug)]
pub struct Finding {
    pub weight: Weight,
    pub what: String,
    /// File and line, address, or package.
    pub place: String,
    pub advice: String,
}

pub fn finding(
    weight: Weight,
    what: impl Into<String>,
    place: impl Into<String>,
    advice: impl Into<String>,
) -> Finding {
    Finding { weight, what: what.into(), place: place.into(), advice: advice.into() }
}

/// A check that could not run is told apart from one that found nothing.
#[derive(Serialize, Debug)]
#[serde(rename_all = "lowercase", tag = "state")]
pub enum Outcome {
    Ran { looked_at: String, findings: Vec<Finding> },
    Skipped { reason: String },
    Failed { reason: String },
}

pub type Checked = anyhow::Result<Outcome>;

pub fn ran(looked_at: impl Into<String>, findings: Vec<Finding>) -> Checked {
    Ok(Outcome::Ran { looked_at: looked_at.into(), findings })
}

pub fn skipped(reason: impl Into<String>) -> Checked {
    Ok(Outcome::Skipped { reason: reason.into() })
}

#[derive(Serialize)]
pub struct Report {
    pub target: String,
    pub checks: Vec<(String, Outcome)>,
}

impl Report {
    pub fn findings(&self) -> impl Iterator<Item = &Finding> {
        self.checks.iter().flat_map(|(_, o)| match o {
            Outcome::Ran { findings, .. } => findings.as_slice(),
            _ => &[],
        })
    }

    pub fn text(&self) -> String {
        let mut s = format!("Mihenk report for {}\n\n", self.target);
        for (name, o) in &self.checks {
            let _ = match o {
                Outcome::Ran { looked_at, findings } if findings.is_empty() => {
                    writeln!(s, "clean    {name}: {looked_at}")
                }
                Outcome::Ran { looked_at, findings } => {
                    writeln!(s, "FOUND {:<2} {name}: {looked_at}", findings.len())
                }
                Outcome::Skipped { reason } => writeln!(s, "NOT RUN  {name}: {reason}"),
                Outcome::Failed { reason } => writeln!(s, "BROKEN   {name}: {reason}"),
            };
        }
        let mut all: Vec<&Finding> = self.findings().collect();
        all.sort_by_key(|f| f.weight);
        for f in &all {
            let _ = write!(s, "\n[{:?}] {}\n  at {}\n  {}\n", f.weight, f.what, f.place, f.advice);
        }
        let _ = writeln!(
            s,
            "\n{} findings. A clean line only covers what it names; NOT RUN and BROKEN lines cover nothing.",
            all.len()
        );
        s
    }
}
