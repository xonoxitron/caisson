//! Implementation of `caisson init [dir]` — scaffolds starter `.csn` guard, C7 declassifier, and README.

use std::fs;
use std::path::Path;

use anyhow::{bail, Result};
use owo_colors::OwoColorize as _;
use serde::Serialize;

use crate::io::{ensure_safe_dir, write_bytes_safe};
use crate::templates::{STARTER_DECLASSIFIER_CSN, STARTER_GUARD_CSN, STARTER_README_MD};

/// Structured JSON report emitted by `caisson init --json`.
#[derive(Debug, Serialize)]
pub struct InitReport {
    /// Canonical schema identifier (`"caisson.init.report/v1"`).
    pub schema: &'static str,
    /// Target workspace directory path.
    pub directory: String,
    /// Relative paths of created template files.
    pub files_created: Vec<String>,
}

/// Runs `caisson init [dir]`.
pub fn run(dir: &Path, force: bool, json: bool) -> Result<()> {
    ensure_safe_dir(dir, "workspace root")?;

    let guards_dir = dir.join("guards");
    let declassifiers_dir = dir.join("declassifiers");
    ensure_safe_dir(&guards_dir, "guards directory")?;
    ensure_safe_dir(&declassifiers_dir, "declassifiers directory")?;

    let targets: [(&str, &str); 3] = [
        ("guards/starter_tls_guard.csn", STARTER_GUARD_CSN),
        (
            "declassifiers/starter_c7_declassifier.csn",
            STARTER_DECLASSIFIER_CSN,
        ),
        ("README.md", STARTER_README_MD),
    ];

    for (rel, _) in &targets {
        let dest = dir.join(rel);
        match fs::symlink_metadata(&dest) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    bail!(
                        "refusing to write starter template through leaf symlink `{}`",
                        dest.display()
                    );
                }
                if !meta.file_type().is_file() {
                    bail!(
                        "refusing to overwrite non-regular path `{}`",
                        dest.display()
                    );
                }
                if !force {
                    bail!(
                        "file `{}` already exists (pass `--force` to overwrite)",
                        dest.display()
                    );
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => return Err(err.into()),
        }
    }

    let mut created = Vec::with_capacity(targets.len());
    for (rel, content) in &targets {
        let dest = dir.join(rel);
        write_bytes_safe(&dest, content.as_bytes(), rel)?;
        created.push((*rel).to_owned());
    }

    let report = InitReport {
        schema: "caisson.init.report/v1",
        directory: dir.display().to_string(),
        files_created: created,
    };

    if json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!(
            "{} Initialized CAISSON workspace at {}",
            "[OK]".green().bold(),
            report.directory.cyan()
        );
        for file in &report.files_created {
            println!("  {} {file}", "+".green());
        }
        println!(
            "  Next: {}",
            format!(
                "caisson verify {}/guards/starter_tls_guard.csn",
                report.directory
            )
            .bold()
        );
    }

    Ok(())
}
