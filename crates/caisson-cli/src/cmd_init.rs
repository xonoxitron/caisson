//! Implementation of `caisson init [dir] [--template <NAME>] [--force] [--json]` -- scaffolds
//! either the default starter guard + C7 declassifier workspace or a specific built-in protocol
//! shield (`http1-guard`, `jsonrpc-mcp`, `mcu-httpd`, `mqtt`, `dns`, `tls-sni`, `modbus`,
//! `c7-declassifier`).

use std::fs;
use std::path::Path;

use anyhow::{bail, Result};
use owo_colors::OwoColorize as _;
use serde::Serialize;

use crate::io::{ensure_safe_dir, write_bytes_safe};
use crate::templates::{
    find_builtin_template, BUILTIN_TEMPLATES, STARTER_DECLASSIFIER_CSN, STARTER_GUARD_CSN,
    STARTER_README_MD,
};

/// Structured JSON report emitted by `caisson init --json`.
#[derive(Debug, Serialize)]
pub struct InitReport {
    /// Canonical schema identifier (`"caisson.init.report/v1"`).
    pub schema: &'static str,
    /// Target workspace directory path.
    pub directory: String,
    /// Optional built-in protocol template selected via `--template`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub template: Option<String>,
    /// Relative paths of created template files.
    pub files_created: Vec<String>,
}

/// Runs `caisson init [dir] [--template <NAME>]`.
pub fn run(dir: &Path, template: Option<&str>, force: bool, json: bool) -> Result<()> {
    ensure_safe_dir(dir, "workspace root")?;

    let (selected_slug, targets): (Option<String>, Vec<(&str, &str)>) = match template {
        Some(raw) => {
            let Some(tpl) = find_builtin_template(raw) else {
                let names: Vec<&str> = BUILTIN_TEMPLATES.iter().map(|t| t.slug).collect();
                bail!(
                    "unknown template `{raw}`; available built-in templates: {}",
                    names.join(", ")
                );
            };
            (Some(tpl.slug.to_owned()), vec![(tpl.filename, tpl.source)])
        }
        None => {
            let guards_dir = dir.join("guards");
            let declassifiers_dir = dir.join("declassifiers");
            ensure_safe_dir(&guards_dir, "guards directory")?;
            ensure_safe_dir(&declassifiers_dir, "declassifiers directory")?;
            (
                None,
                vec![
                    ("guards/starter_tls_guard.csn", STARTER_GUARD_CSN),
                    (
                        "declassifiers/starter_c7_declassifier.csn",
                        STARTER_DECLASSIFIER_CSN,
                    ),
                    ("README.md", STARTER_README_MD),
                ],
            )
        }
    };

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

    let first_spec = created
        .first()
        .cloned()
        .unwrap_or_else(|| "guards/starter_tls_guard.csn".to_owned());

    let report = InitReport {
        schema: "caisson.init.report/v1",
        directory: dir.display().to_string(),
        template: selected_slug,
        files_created: created,
    };

    if json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        if let Some(ref tpl) = report.template {
            println!(
                "{} Scaffolded CAISSON built-in template `{}` in {}",
                "[OK]".green().bold(),
                tpl.cyan().bold(),
                report.directory.cyan()
            );
        } else {
            println!(
                "{} Initialized CAISSON workspace at {}",
                "[OK]".green().bold(),
                report.directory.cyan()
            );
        }
        for file in &report.files_created {
            println!("  {} {file}", "+".green());
        }
        println!(
            "  Next: {}",
            format!("caisson verify {}/{}", report.directory, first_spec).bold()
        );
    }

    Ok(())
}
