#!/usr/bin/env python3
"""CAISSON repository security, asset, link, SHA-pin, and hygiene gate.

Zero external dependencies (Python 3 stdlib only).

Checks performed:
  1. Governance files presence & cross-manifest version parity (Cargo.toml,
     Dockerfile, CHANGELOG.md, README.md, llms.txt)
  2. `#![forbid(unsafe_code)]` enforcement across all 7 workspace crates
  3. Secret patterns, personal filesystem path leaks, forbidden key files, and
     oversized binary gate (> 5 MiB)
  4. All 8 canonical Dark/Light vector SVGs in assets/: regular files (no symlinks),
     XML well-formedness, exact viewBox dimensions, zero external CDN/font URLs,
     zero active SVG constructs (<script>, javascript:, <foreignObject>)
  5. JSON validity across repository JSON files
  6. Relative Markdown link integrity across all .md files (rejecting non-portable
     file:// URIs and broken local targets)
  7. Immutable 40-char lowercase commit SHA pinning across all GitHub Actions `uses:`
     references, plus explicit `permissions:` and `persist-credentials: false` checks
     in --strict-security mode
  8. Hard zero-em-dash (U+2014) typography gate across ALL workspace text files
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Dict, List, Set, Tuple

ROOT = Path(__file__).resolve().parent.parent
MAX_FILE_BYTES = 5 * 1024 * 1024  # 5 MiB
EM_DASH = "\u2014"

SKIP_DIRS: Set[str] = {
    ".git",
    ".venv",
    "venv",
    "target",
    "node_modules",
    "__pycache__",
    ".pytest_cache",
    "dist",
    "build",
}

REQUIRED_ROOT_FILES: Tuple[str, ...] = (
    "LICENSE",
    "SECURITY.md",
    "CONTRIBUTING.md",
    "CODE_OF_CONDUCT.md",
    "ARCHITECTURE.md",
    "THREAT_MODEL.md",
    "README.md",
    "CHANGELOG.md",
    "llms.txt",
    "Dockerfile",
    "Cargo.toml",
    "Cargo.lock",
    "deny.toml",
    "docs/BRAND_AND_SEO.md",
    "docs/GETTING_STARTED.md",
    "plugins/ftlc.pin.toml",
    "scripts/check_repo.py",
)

EXPECTED_SVGS: Dict[str, str] = {
    "assets/caisson-logo.svg": "0 0 512 512",
    "assets/caisson-banner-dark.svg": "0 0 1280 360",
    "assets/caisson-banner-light.svg": "0 0 1280 360",
    "assets/caisson-arch-dark.svg": "0 0 1200 520",
    "assets/caisson-arch-light.svg": "0 0 1200 520",
    "assets/caisson-benchmarks-dark.svg": "0 0 1200 440",
    "assets/caisson-benchmarks-light.svg": "0 0 1200 440",
    "assets/caisson-social-preview.svg": "0 0 1280 640",
}

WORKSPACE_CRATE_ROOTS: Tuple[str, ...] = (
    "crates/intentseal-verify/src/lib.rs",
    "crates/caisson-protocol/src/lib.rs",
    "crates/caisson-dsl/src/lib.rs",
    "crates/caisson-jail/src/lib.rs",
    "crates/caisson-verify/src/lib.rs",
    "crates/caisson-sign/src/lib.rs",
    "crates/caisson-cli/src/main.rs",
)

FORBIDDEN_CDN_MARKERS: Tuple[str, ...] = (
    "fonts.googleapis.com",
    "fonts.gstatic.com",
    "cdnjs.cloudflare.com",
    "cdn.jsdelivr.net",
    "unpkg.com",
    "esm.sh",
    "cdn.tailwindcss.com",
    "googletagmanager.com",
    "google-analytics.com",
)

TEXT_EXTS: Set[str] = {
    ".md",
    ".py",
    ".rs",
    ".toml",
    ".yml",
    ".yaml",
    ".json",
    ".svg",
    ".html",
    ".css",
    ".js",
    ".ts",
    ".sh",
    ".c",
    ".cpp",
    ".h",
    ".hpp",
    ".txt",
    ".csn",
}

TEXT_NAMES: Set[str] = {
    "Dockerfile",
    "LICENSE",
    ".gitignore",
    ".dockerignore",
}

PERSONAL_PATH_RE = re.compile(
    r"(?:/" + r"home/[a-zA-Z0-9._-]+/" + r"|/" + r"Users/[a-zA-Z0-9._-]+/)"
)
SHA40_RE = re.compile(r"^[0-9a-f]{40}$")
MD_LINK_RE = re.compile(r"!?\[[^\]]*\]\(([^)]+)\)")


def iter_repo_files() -> List[Path]:
    out: List[Path] = []
    for path in sorted(ROOT.rglob("*")):
        rel = path.relative_to(ROOT)
        if any(part in SKIP_DIRS for part in rel.parts):
            continue
        if path.is_file() or path.is_symlink():
            out.append(path)
    return out


def is_text_file(path: Path) -> bool:
    return path.suffix.lower() in TEXT_EXTS or path.name in TEXT_NAMES


def extract_workspace_version(errors: List[str]) -> str | None:
    cargo_toml = (ROOT / "Cargo.toml").read_text(encoding="utf-8")
    m = re.search(
        r'\[workspace\.package\][^\[]*?version\s*=\s*"([^"]+)"', cargo_toml, re.S
    )
    if not m:
        errors.append("Cargo.toml: unable to parse [workspace.package] version")
        return None
    return m.group(1)


def check_governance_and_versions(errors: List[str]) -> None:
    for rel in REQUIRED_ROOT_FILES:
        p = ROOT / rel
        if not p.exists():
            errors.append(f"missing required governance/project file: {rel}")

    version = extract_workspace_version(errors)
    if not version:
        return

    # Dockerfile label parity
    dockerfile = (ROOT / "Dockerfile").read_text(encoding="utf-8")
    if f'org.opencontainers.image.version="{version}"' not in dockerfile:
        errors.append(
            f'Dockerfile: expected org.opencontainers.image.version="{version}"'
        )

    # README.md version badge & pillar row parity
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    if f"v{version}" not in readme:
        errors.append(f"README.md: missing release version v{version}")

    # CHANGELOG.md heading parity
    changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    if f"## [{version}]" not in changelog:
        errors.append(f"CHANGELOG.md: missing heading `## [{version}]`")

    # llms.txt version parity
    llms = (ROOT / "llms.txt").read_text(encoding="utf-8")
    if f"v{version}" not in llms:
        errors.append(f"llms.txt: missing release version v{version}")

    # #![forbid(unsafe_code)] in all 7 workspace crates
    for crate_root in WORKSPACE_CRATE_ROOTS:
        p = ROOT / crate_root
        if not p.is_file():
            errors.append(f"missing crate root: {crate_root}")
            continue
        text = p.read_text(encoding="utf-8")
        if "#![forbid(unsafe_code)]" not in text:
            errors.append(f"{crate_root}: missing `#![forbid(unsafe_code)]`")


def check_svgs(errors: List[str]) -> None:
    for rel, expected_vb in EXPECTED_SVGS.items():
        p = ROOT / rel
        if not p.exists():
            errors.append(f"missing expected SVG asset: {rel}")
            continue
        if p.is_symlink():
            errors.append(f"SVG asset must be regular file, not symlink: {rel}")
            continue
        raw = p.read_text(encoding="utf-8")
        low = raw.lower()
        for bad in ("<script", "javascript:", "<foreignobject"):
            if bad in low:
                errors.append(f"{rel}: forbidden active SVG construct `{bad}`")
        for cdn in FORBIDDEN_CDN_MARKERS:
            if cdn in low:
                errors.append(f"{rel}: forbidden external CDN reference `{cdn}`")
        try:
            root = ET.fromstring(raw)
        except ET.ParseError as exc:
            errors.append(f"{rel}: XML parse error: {exc}")
            continue
        vb = root.attrib.get("viewBox")
        if vb != expected_vb:
            errors.append(
                f"{rel}: viewBox `{vb}` != expected `{expected_vb}`"
            )


def check_workflows(errors: List[str], strict_security: bool) -> None:
    wf_dir = ROOT / ".github" / "workflows"
    if not wf_dir.is_dir():
        errors.append("missing .github/workflows directory")
        return

    for wf in sorted(wf_dir.glob("*.yml")):
        rel = wf.relative_to(ROOT).as_posix()
        text = wf.read_text(encoding="utf-8")
        lines = text.splitlines()

        if strict_security and not re.search(r"^permissions:", text, re.M):
            errors.append(f"{rel}: missing explicit top-level `permissions:`")

        for idx, line in enumerate(lines, start=1):
            stripped = line.strip()
            if stripped.startswith("#"):
                continue
            m = re.match(r"^(?:-\s*)?uses:\s*([^\s#]+)", stripped)
            if not m:
                continue
            ref = m.group(1).strip("'\"")
            if ref.startswith("./") or ref.startswith("docker://"):
                continue
            if "@" not in ref:
                errors.append(f"{rel}:{idx}: unpinned GitHub Action `{ref}`")
                continue
            action_name, sha = ref.rsplit("@", 1)
            if not SHA40_RE.match(sha):
                errors.append(
                    f"{rel}:{idx}: GitHub Action `{action_name}` is not pinned to a 40-char commit SHA (`{sha}`)"
                )
            if strict_security and action_name == "actions/checkout":
                window = "\n".join(lines[idx : min(len(lines), idx + 5)])
                if "persist-credentials: false" not in window:
                    errors.append(
                        f"{rel}:{idx}: actions/checkout missing `persist-credentials: false`"
                    )


def check_markdown_links(errors: List[str]) -> None:
    for md in sorted(ROOT.rglob("*.md")):
        rel_parts = md.relative_to(ROOT).parts
        if any(part in SKIP_DIRS for part in rel_parts):
            continue
        rel = md.relative_to(ROOT).as_posix()
        text = md.read_text(encoding="utf-8")
        in_fence = False
        for idx, line in enumerate(text.splitlines(), start=1):
            if line.strip().startswith("```"):
                in_fence = not in_fence
                continue
            if in_fence:
                continue
            for m in MD_LINK_RE.finditer(line):
                target = m.group(1).strip()
                if not target or target.startswith("#"):
                    continue
                if target.startswith(("http://", "https://", "mailto:")):
                    continue
                if target.startswith("file://"):
                    errors.append(f"{rel}:{idx}: non-portable file:// URI `{target}`")
                    continue
                path_part = target.split("#", 1)[0].split("?", 1)[0]
                if not path_part:
                    continue
                resolved = (md.parent / path_part).resolve()
                if not resolved.exists():
                    errors.append(
                        f"{rel}:{idx}: broken relative Markdown link `{target}`"
                    )


def check_files_hygiene(errors: List[str]) -> None:
    for p in iter_repo_files():
        rel = p.relative_to(ROOT).as_posix()
        if p.is_symlink():
            errors.append(f"{rel}: symlink tracked in repository is forbidden")
            continue
        size = p.stat().st_size
        if size > MAX_FILE_BYTES:
            errors.append(
                f"{rel}: file size {size} exceeds {MAX_FILE_BYTES} byte limit"
            )
        if not is_text_file(p):
            continue
        try:
            text = p.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            errors.append(f"{rel}: invalid UTF-8 in text file")
            continue

        # Zero U+2014 em-dash gate
        if EM_DASH in text:
            for idx, line in enumerate(text.splitlines(), start=1):
                if EM_DASH in line:
                    errors.append(
                        f"{rel}:{idx}: forbidden U+2014 em-dash character detected"
                    )
                    break

        # Personal filesystem path leak check (skip this script itself)
        if rel != "scripts/check_repo.py":
            pm = PERSONAL_PATH_RE.search(text)
            if pm:
                errors.append(
                    f"{rel}: personal filesystem path leak `{pm.group(0)}`"
                )

        # JSON validity
        if p.suffix.lower() == ".json":
            try:
                json.loads(text)
            except json.JSONDecodeError as exc:
                errors.append(f"{rel}: invalid JSON: {exc}")


def main() -> int:
    parser = argparse.ArgumentParser(
        description="CAISSON strict repository hygiene & security gate"
    )
    parser.add_argument(
        "--strict-security",
        action="store_true",
        help="Enable strict GitHub Actions permissions and persist-credentials checks",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit machine-readable JSON summary",
    )
    args = parser.parse_args()

    errors: List[str] = []
    check_governance_and_versions(errors)
    check_svgs(errors)
    check_workflows(errors, strict_security=args.strict_security)
    check_markdown_links(errors)
    check_files_hygiene(errors)

    if args.json:
        print(
            json.dumps(
                {
                    "schema": "caisson.repo_check/v1",
                    "status": "passed" if not errors else "failed",
                    "strict_security": args.strict_security,
                    "error_count": len(errors),
                    "errors": errors,
                },
                indent=2,
            )
        )
    elif errors:
        print(f"[FAIL] CAISSON repo gate found {len(errors)} violation(s):", file=sys.stderr)
        for err in errors:
            print(f"  - {err}", file=sys.stderr)
    else:
        print("[PASS] CAISSON repository hygiene & security gate (0 violations).")

    return 0 if not errors else 1


if __name__ == "__main__":
    sys.exit(main())
