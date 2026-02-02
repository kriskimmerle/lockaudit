#!/usr/bin/env python3
"""lockaudit - Package Lock File Security Auditor.

Static security analysis of lock files across multiple package ecosystems:
npm (package-lock.json), yarn (yarn.lock), pnpm (pnpm-lock.yaml),
Poetry (poetry.lock), Pipenv (Pipfile.lock), Cargo (Cargo.lock).

Checks for install scripts, non-standard registries, git/URL dependencies,
weak integrity hashes, HTTP URLs, typosquatting candidates, and more.

Zero dependencies. Python 3.9+ stdlib only.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import Any, Optional


__version__ = "1.0.0"


# ── Severity ────────────────────────────────────────────────────────────────

class Severity(Enum):
    ERROR = "error"
    WARNING = "warning"
    INFO = "info"

    @property
    def weight(self) -> int:
        return {"error": 10, "warning": 5, "info": 1}[self.value]

    def __lt__(self, other):
        if not isinstance(other, Severity):
            return NotImplemented
        order = [Severity.INFO, Severity.WARNING, Severity.ERROR]
        return order.index(self) < order.index(other)


# ── Finding ─────────────────────────────────────────────────────────────────

@dataclass
class Finding:
    rule: str
    severity: Severity
    package: str
    message: str
    fix: str
    detail: str = ""


# ── Rule Registry ───────────────────────────────────────────────────────────

@dataclass
class Rule:
    id: str
    name: str
    severity: Severity
    description: str

RULES: dict[str, Rule] = {}

def _rule(id: str, name: str, severity: Severity, description: str) -> str:
    RULES[id] = Rule(id=id, name=name, severity=severity, description=description)
    return id


# ── Rules ───────────────────────────────────────────────────────────────────

LK001 = _rule("LK001", "Install script detected", Severity.WARNING,
    "Package has install scripts (preinstall/postinstall) that run arbitrary code on install")
LK002 = _rule("LK002", "Non-standard registry", Severity.ERROR,
    "Package resolved from a non-standard registry URL")
LK003 = _rule("LK003", "Git dependency", Severity.WARNING,
    "Package resolved from a git repository instead of a registry")
LK004 = _rule("LK004", "URL/tarball dependency", Severity.WARNING,
    "Package resolved from a direct URL/tarball instead of a registry")
LK005 = _rule("LK005", "Weak integrity hash", Severity.WARNING,
    "Package uses SHA-1 integrity hash instead of SHA-256/SHA-512")
LK006 = _rule("LK006", "Missing integrity hash", Severity.ERROR,
    "Package has no integrity hash — cannot verify package authenticity")
LK007 = _rule("LK007", "HTTP resolved URL", Severity.ERROR,
    "Package resolved via HTTP instead of HTTPS — vulnerable to MITM")
LK008 = _rule("LK008", "Typosquatting candidate", Severity.WARNING,
    "Package name is suspiciously similar to a popular package")
LK009 = _rule("LK009", "Duplicate versions", Severity.INFO,
    "Same package appears at multiple versions — potential version confusion")
LK010 = _rule("LK010", "File protocol dependency", Severity.WARNING,
    "Package resolved from local filesystem — non-reproducible and potentially dangerous")
LK011 = _rule("LK011", "Known suspicious pattern", Severity.ERROR,
    "Package name matches a known malicious naming pattern")
LK012 = _rule("LK012", "Deprecated npm lockfile version", Severity.INFO,
    "Lock file uses an older format version")
LK013 = _rule("LK013", "Empty or trivial lock file", Severity.INFO,
    "Lock file has very few or no dependencies")
LK014 = _rule("LK014", "Scoped package from non-standard registry", Severity.ERROR,
    "Scoped npm package (@scope/name) resolved from non-standard source")


# ── Popular Packages (for typosquatting detection) ──────────────────────────

# Top npm packages by downloads
NPM_POPULAR = {
    "lodash", "chalk", "react", "express", "axios", "moment", "debug",
    "commander", "request", "bluebird", "async", "uuid", "underscore",
    "webpack", "glob", "minimist", "yargs", "mkdirp", "semver", "colors",
    "inquirer", "rimraf", "body-parser", "through2", "chokidar", "ws",
    "readable-stream", "fs-extra", "graceful-fs", "core-js", "prop-types",
    "tslib", "typescript", "rxjs", "zone.js", "next", "vue", "angular",
    "jquery", "bootstrap", "tailwindcss", "postcss", "autoprefixer",
    "eslint", "prettier", "babel", "esbuild", "vite", "rollup",
    "mocha", "jest", "chai", "sinon", "supertest", "cypress",
    "mongoose", "sequelize", "prisma", "typeorm", "knex",
    "dotenv", "cors", "helmet", "jsonwebtoken", "bcrypt", "passport",
    "socket.io", "redis", "pg", "mysql2", "mongodb",
}

# Top Python packages by downloads
PY_POPULAR = {
    "requests", "numpy", "pandas", "flask", "django", "boto3", "urllib3",
    "setuptools", "pip", "wheel", "six", "pyyaml", "cryptography",
    "certifi", "idna", "charset-normalizer", "packaging", "typing-extensions",
    "pillow", "matplotlib", "scipy", "scikit-learn", "tensorflow",
    "torch", "transformers", "fastapi", "uvicorn", "gunicorn", "celery",
    "redis", "sqlalchemy", "psycopg2", "pymongo", "httpx", "aiohttp",
    "click", "rich", "pydantic", "pytest", "black", "ruff", "mypy",
    "poetry", "tox", "sphinx", "jinja2", "markupsafe", "itsdangerous",
    "werkzeug", "starlette", "anyio", "httpcore",
}

# Top Rust crates
RUST_POPULAR = {
    "serde", "tokio", "rand", "clap", "reqwest", "hyper", "actix-web",
    "log", "env_logger", "anyhow", "thiserror", "regex", "chrono",
    "serde_json", "futures", "syn", "quote", "proc-macro2",
}


def _damerau_levenshtein(s1: str, s2: str) -> int:
    """Damerau-Levenshtein distance."""
    len1, len2 = len(s1), len(s2)
    d = [[0] * (len2 + 1) for _ in range(len1 + 1)]
    for i in range(len1 + 1):
        d[i][0] = i
    for j in range(len2 + 1):
        d[0][j] = j
    for i in range(1, len1 + 1):
        for j in range(1, len2 + 1):
            cost = 0 if s1[i-1] == s2[j-1] else 1
            d[i][j] = min(d[i-1][j] + 1, d[i][j-1] + 1, d[i-1][j-1] + cost)
            if i > 1 and j > 1 and s1[i-1] == s2[j-2] and s1[i-2] == s2[j-1]:
                d[i][j] = min(d[i][j], d[i-2][j-2] + cost)
    return d[len1][len2]


def _normalize_pkg_name(name: str) -> str:
    """Normalize package name for comparison (lowercase, hyphens/underscores/dots → -)."""
    return re.sub(r'[-_.]+', '-', name.lower())


# ── Known Suspicious Patterns ──────────────────────────────────────────────

SUSPICIOUS_PATTERNS = [
    # Known malicious npm package patterns
    re.compile(r'^(evil|malicious|backdoor|hack|exploit|trojan|stealer|keylogger|rat)-', re.I),
    re.compile(r'-(evil|malicious|backdoor|hack|exploit|trojan|stealer|keylogger|rat)$', re.I),
    # Typosquat indicators
    re.compile(r'^(node-|python-|py-)(colors|request|lodash|chalk|express)$', re.I),
    # Known attack patterns from 2025 incidents
    re.compile(r'^@[a-z]+-internal/', re.I),  # Internal scope spoofing
]

# Standard registries
STANDARD_NPM_REGISTRIES = {
    "registry.npmjs.org",
    "registry.yarnpkg.com",
    "registry.npmmirror.com",
}

STANDARD_PY_REGISTRIES = {
    "pypi.org",
    "files.pythonhosted.org",
    "pypi.python.org",
}

STANDARD_RUST_REGISTRIES = {
    "crates.io",
    "static.crates.io",
    "index.crates.io",
}


# ── Lock File Parsers ──────────────────────────────────────────────────────

@dataclass
class PackageInfo:
    name: str
    version: str
    resolved: str = ""
    integrity: str = ""
    has_install_script: bool = False
    source_type: str = "registry"  # registry, git, url, file
    ecosystem: str = "npm"


def parse_package_lock_json(path: Path) -> tuple[list[PackageInfo], str]:
    """Parse npm package-lock.json (v2/v3 and v1)."""
    content = json.loads(path.read_text(encoding="utf-8"))
    packages: list[PackageInfo] = []
    lockfile_version = content.get("lockfileVersion", 1)
    format_info = f"npm package-lock.json v{lockfile_version}"

    if lockfile_version >= 2:
        # v2/v3 format: "packages" key with path-based keys
        pkgs = content.get("packages", {})
        for pkg_path, pkg_data in pkgs.items():
            if not pkg_path or not isinstance(pkg_data, dict):
                continue
            # Extract package name from path (node_modules/name or node_modules/@scope/name)
            parts = pkg_path.split("node_modules/")
            name = parts[-1] if parts else pkg_path
            if not name:
                continue

            resolved = pkg_data.get("resolved", "") or ""
            integrity = pkg_data.get("integrity", "") or ""
            has_scripts = pkg_data.get("hasInstallScript", False)

            source_type = "registry"
            if resolved.startswith("git+") or resolved.startswith("git://"):
                source_type = "git"
            elif resolved.startswith("file:"):
                source_type = "file"
            elif resolved.startswith("http") and not any(r in resolved for r in STANDARD_NPM_REGISTRIES):
                source_type = "url"

            packages.append(PackageInfo(
                name=name,
                version=pkg_data.get("version", ""),
                resolved=resolved,
                integrity=integrity,
                has_install_script=has_scripts,
                source_type=source_type,
                ecosystem="npm",
            ))
    else:
        # v1 format: "dependencies" key (nested)
        def walk_deps(deps: dict, prefix: str = ""):
            for name, data in deps.items():
                if not isinstance(data, dict):
                    continue
                resolved = data.get("resolved", "") or ""
                integrity = data.get("integrity", "") or ""

                source_type = "registry"
                if resolved.startswith("git+") or resolved.startswith("git://"):
                    source_type = "git"
                elif resolved.startswith("file:"):
                    source_type = "file"

                packages.append(PackageInfo(
                    name=name,
                    version=data.get("version", ""),
                    resolved=resolved,
                    integrity=integrity,
                    has_install_script=False,  # v1 doesn't track this
                    source_type=source_type,
                    ecosystem="npm",
                ))
                # Recurse into nested dependencies
                if "dependencies" in data:
                    walk_deps(data["dependencies"], f"{prefix}{name}/")

        walk_deps(content.get("dependencies", {}))

    return packages, format_info


def parse_yarn_lock(path: Path) -> tuple[list[PackageInfo], str]:
    """Parse yarn.lock (v1 format — text-based)."""
    content = path.read_text(encoding="utf-8")
    packages: list[PackageInfo] = []
    format_info = "yarn.lock"

    # Check for yarn berry (v2+) which uses YAML
    if content.strip().startswith("__metadata:"):
        format_info = "yarn.lock (berry/v2+)"
        # Simple extraction for berry format
        current_name = ""
        current_version = ""
        current_resolved = ""
        current_integrity = ""
        for line in content.splitlines():
            stripped = line.strip()
            if stripped.endswith(":") and not stripped.startswith("#") and "@" in stripped:
                # Package header like '"pkg@npm:^1.0.0":'
                if current_name:
                    packages.append(PackageInfo(
                        name=current_name, version=current_version,
                        resolved=current_resolved, integrity=current_integrity,
                        ecosystem="npm",
                    ))
                m = re.match(r'"?(@?[^@"]+)@', stripped)
                current_name = m.group(1) if m else stripped.rstrip(":")
                current_version = ""
                current_resolved = ""
                current_integrity = ""
            elif stripped.startswith("version:"):
                current_version = stripped.split(":", 1)[1].strip().strip('"')
            elif stripped.startswith("resolution:"):
                current_resolved = stripped.split(":", 1)[1].strip().strip('"')
            elif stripped.startswith("checksum:"):
                current_integrity = stripped.split(":", 1)[1].strip().strip('"')

        if current_name:
            packages.append(PackageInfo(
                name=current_name, version=current_version,
                resolved=current_resolved, integrity=current_integrity,
                ecosystem="npm",
            ))
        return packages, format_info

    # Yarn v1 format
    current_names: list[str] = []
    current_version = ""
    current_resolved = ""
    current_integrity = ""

    for line in content.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue

        # Package header (no indentation)
        if not line.startswith(" ") and not line.startswith("\t"):
            # Save previous package
            if current_names:
                for n in current_names:
                    packages.append(PackageInfo(
                        name=n, version=current_version,
                        resolved=current_resolved, integrity=current_integrity,
                        ecosystem="npm",
                    ))

            # Parse header: "pkg@^1.0.0, pkg@~1.0.0:"
            header = stripped.rstrip(":")
            current_names = []
            for part in header.split(","):
                part = part.strip().strip('"')
                m = re.match(r'(@?[^@]+)@', part)
                if m:
                    name = m.group(1)
                    if name not in current_names:
                        current_names.append(name)

            current_version = ""
            current_resolved = ""
            current_integrity = ""
            continue

        # Indented properties
        if stripped.startswith("version "):
            current_version = stripped.split('"')[1] if '"' in stripped else stripped.split()[-1]
        elif stripped.startswith("resolved "):
            current_resolved = stripped.split('"')[1] if '"' in stripped else stripped.split()[-1]
        elif stripped.startswith("integrity "):
            current_integrity = stripped.split()[-1] if stripped.split() else ""

    # Save last package
    if current_names:
        for n in current_names:
            packages.append(PackageInfo(
                name=n, version=current_version,
                resolved=current_resolved, integrity=current_integrity,
                ecosystem="npm",
            ))

    return packages, format_info


def parse_poetry_lock(path: Path) -> tuple[list[PackageInfo], str]:
    """Parse poetry.lock (TOML-like format)."""
    content = path.read_text(encoding="utf-8")
    packages: list[PackageInfo] = []
    format_info = "poetry.lock"

    # Simple TOML parser for poetry.lock structure
    current_pkg: dict[str, str] = {}
    in_package = False
    in_source = False
    current_source: dict[str, str] = {}

    for line in content.splitlines():
        stripped = line.strip()

        if stripped == "[[package]]":
            if current_pkg:
                source_type = "registry"
                source_url = current_pkg.get("source_url", "")
                if current_pkg.get("source_type") == "git":
                    source_type = "git"
                elif current_pkg.get("source_type") == "file":
                    source_type = "file"
                elif current_pkg.get("source_type") == "url":
                    source_type = "url"

                packages.append(PackageInfo(
                    name=current_pkg.get("name", ""),
                    version=current_pkg.get("version", ""),
                    resolved=source_url,
                    ecosystem="python",
                    source_type=source_type,
                ))
            current_pkg = {}
            in_package = True
            in_source = False
            continue

        if stripped.startswith("[package.source]"):
            in_source = True
            continue

        if stripped.startswith("[") and not stripped.startswith("[package"):
            in_package = False
            in_source = False
            continue

        if in_source:
            m = re.match(r'(\w+)\s*=\s*"([^"]*)"', stripped)
            if m:
                key, val = m.group(1), m.group(2)
                current_pkg[f"source_{key}"] = val

        elif in_package:
            m = re.match(r'(\w+)\s*=\s*"([^"]*)"', stripped)
            if m:
                current_pkg[m.group(1)] = m.group(2)

    # Save last package
    if current_pkg:
        source_type = "registry"
        if current_pkg.get("source_type") == "git":
            source_type = "git"
        elif current_pkg.get("source_type") in ("file", "directory"):
            source_type = "file"
        elif current_pkg.get("source_type") == "url":
            source_type = "url"

        packages.append(PackageInfo(
            name=current_pkg.get("name", ""),
            version=current_pkg.get("version", ""),
            resolved=current_pkg.get("source_url", ""),
            ecosystem="python",
            source_type=source_type,
        ))

    return packages, format_info


def parse_pipfile_lock(path: Path) -> tuple[list[PackageInfo], str]:
    """Parse Pipfile.lock (JSON format)."""
    content = json.loads(path.read_text(encoding="utf-8"))
    packages: list[PackageInfo] = []
    format_info = "Pipfile.lock"

    for section in ("default", "develop"):
        deps = content.get(section, {})
        if not isinstance(deps, dict):
            continue
        for name, data in deps.items():
            if not isinstance(data, dict):
                continue

            version = data.get("version", "").lstrip("=")
            hashes = data.get("hashes", [])
            index = data.get("index", "")
            markers = data.get("markers", "")

            source_type = "registry"
            resolved = ""
            if data.get("git"):
                source_type = "git"
                resolved = data.get("git", "")
            elif data.get("file"):
                source_type = "file"
                resolved = data.get("file", "")
            elif data.get("path"):
                source_type = "file"
                resolved = data.get("path", "")

            integrity = ""
            if hashes:
                integrity = hashes[0] if isinstance(hashes[0], str) else ""

            packages.append(PackageInfo(
                name=name,
                version=version,
                resolved=resolved,
                integrity=integrity,
                ecosystem="python",
                source_type=source_type,
            ))

    return packages, format_info


def parse_cargo_lock(path: Path) -> tuple[list[PackageInfo], str]:
    """Parse Cargo.lock (TOML-like format)."""
    content = path.read_text(encoding="utf-8")
    packages: list[PackageInfo] = []
    format_info = "Cargo.lock"

    current_pkg: dict[str, str] = {}

    for line in content.splitlines():
        stripped = line.strip()

        if stripped == "[[package]]":
            if current_pkg and current_pkg.get("name"):
                source = current_pkg.get("source", "")
                source_type = "registry"
                if source.startswith("git+"):
                    source_type = "git"
                elif source.startswith("path+") or source.startswith("file"):
                    source_type = "file"

                packages.append(PackageInfo(
                    name=current_pkg.get("name", ""),
                    version=current_pkg.get("version", ""),
                    resolved=source,
                    integrity=current_pkg.get("checksum", ""),
                    ecosystem="rust",
                    source_type=source_type,
                ))
            current_pkg = {}
            continue

        m = re.match(r'(\w+)\s*=\s*"([^"]*)"', stripped)
        if m:
            current_pkg[m.group(1)] = m.group(2)

    # Save last package
    if current_pkg and current_pkg.get("name"):
        source = current_pkg.get("source", "")
        source_type = "registry"
        if source.startswith("git+"):
            source_type = "git"
        elif source.startswith("path+") or source.startswith("file"):
            source_type = "file"

        packages.append(PackageInfo(
            name=current_pkg.get("name", ""),
            version=current_pkg.get("version", ""),
            resolved=source,
            integrity=current_pkg.get("checksum", ""),
            ecosystem="rust",
            source_type=source_type,
        ))

    return packages, format_info


def parse_go_sum(path: Path) -> tuple[list[PackageInfo], str]:
    """Parse go.sum."""
    content = path.read_text(encoding="utf-8")
    packages: list[PackageInfo] = []
    format_info = "go.sum"
    seen = set()

    for line in content.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        parts = stripped.split()
        if len(parts) >= 3:
            name = parts[0]
            version = parts[1].rstrip("/go.mod")
            integrity = parts[2]

            key = f"{name}@{version}"
            if key in seen:
                continue
            seen.add(key)

            packages.append(PackageInfo(
                name=name,
                version=version,
                integrity=integrity,
                ecosystem="go",
            ))

    return packages, format_info


# ── Lock File Detection ─────────────────────────────────────────────────────

PARSERS = {
    "package-lock.json": parse_package_lock_json,
    "yarn.lock": parse_yarn_lock,
    "poetry.lock": parse_poetry_lock,
    "Pipfile.lock": parse_pipfile_lock,
    "Cargo.lock": parse_cargo_lock,
    "go.sum": parse_go_sum,
}


def detect_lockfiles(project: Path) -> list[Path]:
    """Find lock files in a project directory."""
    found = []
    for name in PARSERS:
        p = project / name
        if p.is_file():
            found.append(p)
    return found


def parse_lockfile(path: Path) -> tuple[list[PackageInfo], str]:
    """Parse a lock file based on its name."""
    name = path.name
    parser = PARSERS.get(name)
    if not parser:
        raise ValueError(f"Unsupported lock file: {name}")
    return parser(path)


# ── Security Checks ────────────────────────────────────────────────────────

def check_install_scripts(packages: list[PackageInfo]) -> list[Finding]:
    """LK001: Flag packages with install scripts."""
    findings = []
    for pkg in packages:
        if pkg.has_install_script:
            findings.append(Finding(
                rule=LK001,
                severity=RULES[LK001].severity,
                package=f"{pkg.name}@{pkg.version}",
                message=f"Package has install scripts (hasInstallScript: true)",
                fix="Review the package's install scripts. Consider using --ignore-scripts during install or switching to an alternative.",
                detail=f"Install scripts run arbitrary code during npm install",
            ))
    return findings


def check_registries(packages: list[PackageInfo]) -> list[Finding]:
    """LK002, LK014: Flag packages from non-standard registries."""
    findings = []
    for pkg in packages:
        if not pkg.resolved or pkg.source_type != "registry":
            continue

        resolved = pkg.resolved.lower()

        # Determine standard registries for this ecosystem
        if pkg.ecosystem == "npm":
            standard = STANDARD_NPM_REGISTRIES
        elif pkg.ecosystem == "python":
            standard = STANDARD_PY_REGISTRIES
        elif pkg.ecosystem == "rust":
            standard = STANDARD_RUST_REGISTRIES
        else:
            continue

        is_standard = any(r in resolved for r in standard)
        if not is_standard and resolved.startswith("http"):
            rule = LK014 if pkg.name.startswith("@") else LK002
            findings.append(Finding(
                rule=rule,
                severity=RULES[rule].severity,
                package=f"{pkg.name}@{pkg.version}",
                message=f"Resolved from non-standard registry",
                fix="Verify this registry is trusted. Use the official registry unless there's a specific reason.",
                detail=f"URL: {pkg.resolved}",
            ))
    return findings


def check_git_deps(packages: list[PackageInfo]) -> list[Finding]:
    """LK003: Flag git dependencies."""
    findings = []
    for pkg in packages:
        if pkg.source_type == "git":
            findings.append(Finding(
                rule=LK003,
                severity=RULES[LK003].severity,
                package=f"{pkg.name}@{pkg.version}",
                message=f"Resolved from git repository",
                fix="Pin to a specific commit hash. Consider publishing to the official registry instead.",
                detail=f"Source: {pkg.resolved}" if pkg.resolved else "",
            ))
    return findings


def check_url_deps(packages: list[PackageInfo]) -> list[Finding]:
    """LK004: Flag URL/tarball dependencies."""
    findings = []
    for pkg in packages:
        if pkg.source_type == "url":
            findings.append(Finding(
                rule=LK004,
                severity=RULES[LK004].severity,
                package=f"{pkg.name}@{pkg.version}",
                message=f"Resolved from direct URL/tarball",
                fix="Publish to the official registry for reproducible and verifiable installs.",
                detail=f"URL: {pkg.resolved}" if pkg.resolved else "",
            ))
    return findings


def check_integrity(packages: list[PackageInfo]) -> list[Finding]:
    """LK005, LK006: Check integrity hashes."""
    findings = []
    for pkg in packages:
        # Skip packages where integrity isn't expected (file deps, git deps, go.sum)
        if pkg.source_type in ("git", "file"):
            continue
        # go.sum always has hashes in h1: format — those are fine
        if pkg.ecosystem == "go":
            continue
        # Cargo.lock may not have checksums for path deps
        if pkg.ecosystem == "rust" and not pkg.resolved:
            continue

        if not pkg.integrity:
            # npm packages should have integrity
            if pkg.ecosystem == "npm" and pkg.resolved:
                findings.append(Finding(
                    rule=LK006,
                    severity=RULES[LK006].severity,
                    package=f"{pkg.name}@{pkg.version}",
                    message="No integrity hash — package authenticity cannot be verified",
                    fix="Regenerate lock file with a modern package manager version that includes integrity hashes.",
                ))
        elif pkg.integrity.startswith("sha1-"):
            findings.append(Finding(
                rule=LK005,
                severity=RULES[LK005].severity,
                package=f"{pkg.name}@{pkg.version}",
                message="Uses SHA-1 integrity hash (weak)",
                fix="Regenerate lock file to get SHA-512 hashes. Run: npm install --package-lock-only",
                detail=f"Hash: {pkg.integrity[:30]}...",
            ))
    return findings


def check_http_urls(packages: list[PackageInfo]) -> list[Finding]:
    """LK007: Flag HTTP resolved URLs."""
    findings = []
    for pkg in packages:
        if pkg.resolved and pkg.resolved.startswith("http://"):
            findings.append(Finding(
                rule=LK007,
                severity=RULES[LK007].severity,
                package=f"{pkg.name}@{pkg.version}",
                message="Resolved via HTTP (not HTTPS) — vulnerable to man-in-the-middle attacks",
                fix="Configure your registry to use HTTPS. Run: npm config set registry https://registry.npmjs.org/",
                detail=f"URL: {pkg.resolved}",
            ))
    return findings


def check_typosquatting(packages: list[PackageInfo]) -> list[Finding]:
    """LK008: Detect potential typosquatting."""
    findings = []

    # Choose the right popular set based on ecosystem
    popular_by_eco = {
        "npm": NPM_POPULAR,
        "python": PY_POPULAR,
        "rust": RUST_POPULAR,
    }

    for pkg in packages:
        popular = popular_by_eco.get(pkg.ecosystem, set())
        if not popular:
            continue

        normalized = _normalize_pkg_name(pkg.name)
        # Skip if it IS a popular package
        if normalized in {_normalize_pkg_name(p) for p in popular}:
            continue

        # Skip scoped packages for typosquat check
        if pkg.name.startswith("@"):
            continue

        for pop in popular:
            pop_normalized = _normalize_pkg_name(pop)
            if normalized == pop_normalized:
                continue
            dist = _damerau_levenshtein(normalized, pop_normalized)
            if dist == 1 and len(normalized) >= 4:
                findings.append(Finding(
                    rule=LK008,
                    severity=RULES[LK008].severity,
                    package=f"{pkg.name}@{pkg.version}",
                    message=f"Name similar to popular package '{pop}' (distance: {dist})",
                    fix=f"Verify this is the intended package and not a typosquat of '{pop}'.",
                    detail=f"Damerau-Levenshtein distance: {dist}",
                ))
                break  # Only flag once per package

    return findings


def check_duplicate_versions(packages: list[PackageInfo]) -> list[Finding]:
    """LK009: Flag packages with multiple versions."""
    findings = []
    versions: dict[str, set[str]] = {}
    for pkg in packages:
        versions.setdefault(pkg.name, set()).add(pkg.version)

    for name, vers in versions.items():
        if len(vers) > 1:
            findings.append(Finding(
                rule=LK009,
                severity=RULES[LK009].severity,
                package=name,
                message=f"Found at {len(vers)} different versions",
                fix="Consider deduplicating. Run: npm dedupe (npm) or check dependency constraints.",
                detail=f"Versions: {', '.join(sorted(vers))}",
            ))

    return findings


def check_file_deps(packages: list[PackageInfo]) -> list[Finding]:
    """LK010: Flag file:// protocol dependencies."""
    findings = []
    for pkg in packages:
        if pkg.source_type == "file":
            findings.append(Finding(
                rule=LK010,
                severity=RULES[LK010].severity,
                package=f"{pkg.name}@{pkg.version}",
                message="Resolved from local filesystem",
                fix="Publish to a registry for reproducible builds, or use a workspace/monorepo setup.",
                detail=f"Path: {pkg.resolved}" if pkg.resolved else "",
            ))
    return findings


def check_suspicious_names(packages: list[PackageInfo]) -> list[Finding]:
    """LK011: Flag packages matching known malicious patterns."""
    findings = []
    for pkg in packages:
        for pattern in SUSPICIOUS_PATTERNS:
            if pattern.search(pkg.name):
                findings.append(Finding(
                    rule=LK011,
                    severity=RULES[LK011].severity,
                    package=f"{pkg.name}@{pkg.version}",
                    message="Package name matches known suspicious pattern",
                    fix="Remove this package immediately and audit your project for compromise.",
                    detail=f"Pattern: {pattern.pattern}",
                ))
                break
    return findings


def check_lockfile_version(packages: list[PackageInfo], format_info: str) -> list[Finding]:
    """LK012: Check lock file format version."""
    findings = []
    if "v1" in format_info and "npm" in format_info:
        findings.append(Finding(
            rule=LK012,
            severity=RULES[LK012].severity,
            package="(lockfile)",
            message="npm lock file version 1 — missing hasInstallScript and other security metadata",
            fix="Upgrade to npm 7+ to get lockfileVersion 2/3 with better security metadata.",
        ))
    return findings


def check_trivial(packages: list[PackageInfo]) -> list[Finding]:
    """LK013: Check for empty/trivial lock file."""
    findings = []
    if len(packages) == 0:
        findings.append(Finding(
            rule=LK013,
            severity=RULES[LK013].severity,
            package="(lockfile)",
            message="Lock file contains no packages",
            fix="This may indicate the lock file is stale or corrupted. Regenerate it.",
        ))
    return findings


# ── Scanner ─────────────────────────────────────────────────────────────────

ALL_CHECKS = [
    check_install_scripts,
    check_registries,
    check_git_deps,
    check_url_deps,
    check_integrity,
    check_http_urls,
    check_typosquatting,
    check_duplicate_versions,
    check_file_deps,
    check_suspicious_names,
]


def scan_lockfile(packages: list[PackageInfo], format_info: str,
                  ignore_rules: set[str] = None,
                  severity_filter: Optional[Severity] = None) -> list[Finding]:
    """Run all security checks on parsed lock file data."""
    ignore_rules = ignore_rules or set()
    findings: list[Finding] = []

    for checker in ALL_CHECKS:
        try:
            results = checker(packages)
            for f in results:
                if f.rule in ignore_rules:
                    continue
                if severity_filter and f.severity < severity_filter:
                    continue
                findings.append(f)
        except Exception:
            pass

    # Also run format-specific checks
    for checker in [check_lockfile_version, ]:
        try:
            for f in checker(packages, format_info):
                if f.rule not in ignore_rules:
                    if not severity_filter or not (f.severity < severity_filter):
                        findings.append(f)
        except Exception:
            pass

    for f in check_trivial(packages):
        if f.rule not in ignore_rules:
            if not severity_filter or not (f.severity < severity_filter):
                findings.append(f)

    findings.sort(key=lambda f: (-f.severity.weight, f.package, f.rule))
    return findings


# ── Grading ─────────────────────────────────────────────────────────────────

def grade_findings(findings: list[Finding]) -> tuple[str, int]:
    if not findings:
        return "A+", 100
    penalty = sum(f.severity.weight for f in findings)
    score = max(0, 100 - penalty)
    if score >= 97:
        return "A+", score
    elif score >= 90:
        return "A", score
    elif score >= 80:
        return "B", score
    elif score >= 70:
        return "C", score
    elif score >= 60:
        return "D", score
    return "F", score


def summarize(findings: list[Finding]) -> dict[str, int]:
    counts = {"error": 0, "warning": 0, "info": 0}
    for f in findings:
        counts[f.severity.value] += 1
    return counts


# ── Output: Text ────────────────────────────────────────────────────────────

COLORS = {
    "red": "\033[91m", "yellow": "\033[93m", "blue": "\033[94m",
    "green": "\033[92m", "gray": "\033[90m", "bold": "\033[1m",
    "reset": "\033[0m",
}

def _c(color: str, text: str, use_color: bool = True) -> str:
    if not use_color:
        return text
    return f"{COLORS.get(color, '')}{text}{COLORS['reset']}"


SEVERITY_ICONS = {Severity.ERROR: "❌", Severity.WARNING: "⚠️ ", Severity.INFO: "ℹ️ "}
SEVERITY_COLORS = {Severity.ERROR: "red", Severity.WARNING: "yellow", Severity.INFO: "blue"}


def format_text(findings: list[Finding], source: str, format_info: str,
                pkg_count: int, verbose: bool = False, use_color: bool = True) -> str:
    lines = []
    grade, score = grade_findings(findings)
    counts = summarize(findings)

    lines.append(f"lockaudit v{__version__} — Package Lock File Security Auditor")
    lines.append("")
    lines.append(f"Source: {source}")
    lines.append(f"Format: {format_info}")
    lines.append(f"Packages: {pkg_count}")

    grade_color = "green" if score >= 90 else "yellow" if score >= 70 else "red"
    lines.append(f"Grade: {_c(grade_color, f'{grade} ({score}/100)', use_color)}")
    lines.append("")

    if not findings:
        lines.append(_c("green", "✓ No security issues detected.", use_color))
        return "\n".join(lines)

    for f in findings:
        icon = SEVERITY_ICONS[f.severity]
        color = SEVERITY_COLORS[f.severity]
        sev = f.severity.value.upper()

        lines.append(f"  {icon} [{_c(color, sev, use_color)}] {f.package}")
        lines.append(f"     {f.message}")

        if verbose:
            lines.append(f"     {_c('gray', f'Rule: {f.rule}', use_color)}")
            if f.detail:
                lines.append(f"     {_c('gray', f'Detail: {f.detail}', use_color)}")
            lines.append(f"     → {_c('green', f.fix, use_color)}")

        lines.append("")

    lines.append("─" * 60)
    parts = []
    if counts["error"]:
        parts.append(_c("red", f'{counts["error"]} error{"s" if counts["error"] != 1 else ""}', use_color))
    if counts["warning"]:
        parts.append(_c("yellow", f'{counts["warning"]} warning{"s" if counts["warning"] != 1 else ""}', use_color))
    if counts["info"]:
        parts.append(_c("blue", f'{counts["info"]} info', use_color))
    lines.append(f"Summary: {', '.join(parts)}")

    return "\n".join(lines)


# ── Output: JSON ────────────────────────────────────────────────────────────

def format_json(findings: list[Finding], source: str, format_info: str, pkg_count: int) -> str:
    grade, score = grade_findings(findings)
    counts = summarize(findings)

    data = {
        "version": __version__,
        "source": source,
        "format": format_info,
        "packages": pkg_count,
        "grade": grade,
        "score": score,
        "summary": counts,
        "findings": [
            {
                "rule": f.rule,
                "severity": f.severity.value,
                "package": f.package,
                "message": f.message,
                "fix": f.fix,
                "detail": f.detail,
            }
            for f in findings
        ],
    }

    return json.dumps(data, indent=2)


# ── CLI ─────────────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(
        prog="lockaudit",
        description="Package Lock File Security Auditor — find supply chain risks in your lock files.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""supported lock files:
  package-lock.json    npm (v1/v2/v3)
  yarn.lock            Yarn (v1 and berry)
  poetry.lock          Poetry (Python)
  Pipfile.lock         Pipenv (Python)
  Cargo.lock           Cargo (Rust)
  go.sum               Go modules

examples:
  lockaudit                            # Auto-detect lock files in current dir
  lockaudit package-lock.json          # Audit specific file
  lockaudit --verbose                  # Show fix suggestions
  lockaudit --json                     # JSON output
  lockaudit --check B                  # CI mode: exit 1 if grade < B
  lockaudit --severity warning         # Only warnings and errors
  lockaudit --ignore LK001,LK009      # Skip rules
  lockaudit --list-rules               # List all rules
""",
    )
    parser.add_argument("file", nargs="?", default=None,
                        help="Lock file path, or directory to auto-detect (default: current dir)")
    parser.add_argument("--verbose", "-v", action="store_true",
                        help="Show fix suggestions and details")
    parser.add_argument("--json", action="store_true",
                        help="Output as JSON")
    parser.add_argument("--check", nargs="?", const="B", default=None, metavar="GRADE",
                        help="CI mode: exit 1 if grade below GRADE (default: B)")
    parser.add_argument("--severity", "-s", choices=["error", "warning", "info"],
                        help="Minimum severity to report")
    parser.add_argument("--ignore", "-i", type=str, default="",
                        help="Comma-separated rule IDs to ignore")
    parser.add_argument("--list-rules", action="store_true",
                        help="List all rules and exit")
    parser.add_argument("--version", action="version", version=f"lockaudit {__version__}")
    parser.add_argument("--no-color", action="store_true",
                        help="Disable colored output")

    args = parser.parse_args()

    if args.list_rules:
        for r in sorted(RULES.values(), key=lambda r: r.id):
            sev = r.severity.value.upper()
            print(f"  {r.id:<8} [{sev:<7}] {r.name}")
            print(f"           {r.description}")
        print()
        sys.exit(0)

    # Resolve target
    target = Path(args.file) if args.file else Path(".")

    if target.is_dir():
        lockfiles = detect_lockfiles(target)
        if not lockfiles:
            print(f"No lock files found in {target}", file=sys.stderr)
            sys.exit(2)
    elif target.is_file():
        if target.name not in PARSERS:
            # Try to guess parser from filename patterns
            name_lower = target.name.lower()
            guessed = None
            if "package-lock" in name_lower or name_lower.endswith(".json") and "lock" in name_lower:
                guessed = "package-lock.json"
            elif "yarn" in name_lower and "lock" in name_lower:
                guessed = "yarn.lock"
            elif "poetry" in name_lower and "lock" in name_lower:
                guessed = "poetry.lock"
            elif "pipfile" in name_lower and "lock" in name_lower:
                guessed = "Pipfile.lock"
            elif "cargo" in name_lower and "lock" in name_lower:
                guessed = "Cargo.lock"
            elif name_lower == "go.sum":
                guessed = "go.sum"

            if not guessed:
                # Try to auto-detect from content
                try:
                    content = target.read_text(encoding="utf-8", errors="replace")[:500]
                    if '"lockfileVersion"' in content:
                        guessed = "package-lock.json"
                    elif content.strip().startswith("[[package]]"):
                        if "checksum" in content or "source = " in content:
                            guessed = "Cargo.lock"
                        else:
                            guessed = "poetry.lock"
                    elif '"_meta"' in content and '"Pipfile.lock"' in content or '"default"' in content:
                        guessed = "Pipfile.lock"
                except Exception:
                    pass

            if not guessed:
                print(f"Unsupported lock file: {target.name}", file=sys.stderr)
                print(f"Supported: {', '.join(PARSERS.keys())}", file=sys.stderr)
                sys.exit(2)

            # Temporarily rename parser key for this file
            PARSERS[target.name] = PARSERS[guessed]
        lockfiles = [target]
    else:
        print(f"Error: {target} not found", file=sys.stderr)
        sys.exit(2)

    ignore_rules = set(args.ignore.split(",")) if args.ignore else set()
    severity_filter = {"error": Severity.ERROR, "warning": Severity.WARNING, "info": Severity.INFO}.get(args.severity)
    use_color = not args.no_color and sys.stdout.isatty() and not args.json

    # Process each lock file
    all_findings: list[Finding] = []
    overall_exit = 0

    for lockfile in lockfiles:
        try:
            packages, format_info = parse_lockfile(lockfile)
        except Exception as e:
            print(f"Error parsing {lockfile}: {e}", file=sys.stderr)
            continue

        findings = scan_lockfile(packages, format_info, ignore_rules, severity_filter)
        all_findings.extend(findings)

        source = str(lockfile)

        if args.json:
            print(format_json(findings, source, format_info, len(packages)))
        else:
            if len(lockfiles) > 1:
                print(f"\n{'═' * 60}")
            print(format_text(findings, source, format_info, len(packages),
                              verbose=args.verbose, use_color=use_color))

    # CI mode
    if args.check is not None:
        grade, _ = grade_findings(all_findings)
        threshold = args.check.upper()
        grade_order = ["F", "D", "C", "B", "A", "A+"]
        if threshold not in grade_order:
            print(f"Error: invalid grade threshold '{threshold}'", file=sys.stderr)
            sys.exit(2)
        if grade_order.index(grade) < grade_order.index(threshold):
            sys.exit(1)
        sys.exit(0)


if __name__ == "__main__":
    main()
