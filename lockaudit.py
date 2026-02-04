#!/usr/bin/env python3
"""lockaudit - Python Lockfile Security & Integrity Auditor.

Statically audits Python lockfiles for structural security issues:
missing hashes, HTTP sources, dependency confusion risks, duplicate
packages, suspicious URLs, and more.

Unlike pip-audit/uv-secure (which query vulnerability databases),
lockaudit checks the lockfile ITSELF for integrity and security problems —
no network required.

Supported lockfile formats:
  - requirements.txt (with hashes/pinning)
  - uv.lock
  - poetry.lock
  - Pipfile.lock
  - pylock.toml (PEP 751)

Usage:
    python lockaudit.py                      # Auto-detect lockfiles
    python lockaudit.py requirements.txt     # Scan specific file
    python lockaudit.py --check              # CI mode (exit 1 if issues)
    python lockaudit.py --json               # JSON output
    python lockaudit.py --fix                # Show fix suggestions

Requires: Python 3.9+, zero dependencies.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional


__version__ = "0.1.0"

SEVERITY_WEIGHT = {"critical": 15, "high": 10, "medium": 5, "low": 2, "info": 0}
SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


@dataclass
class Finding:
    rule: str
    severity: str
    message: str
    path: str = ""
    package: str = ""
    fix: str = ""
    detail: str = ""


@dataclass
class PackageEntry:
    name: str
    version: str
    hashes: list[str] = field(default_factory=list)
    source_url: str = ""
    index_url: str = ""
    extras: list[str] = field(default_factory=list)
    line: int = 0


@dataclass
class LockfileInfo:
    format: str  # requirements, uv, poetry, pipfile, pylock
    path: str
    packages: list[PackageEntry] = field(default_factory=list)


@dataclass
class ScanResult:
    findings: list[Finding] = field(default_factory=list)
    score: int = 100
    grade: str = "A+"
    files_scanned: int = 0
    packages_scanned: int = 0
    lockfile_format: str = ""


# ── Lockfile Parsers ─────────────────────────────────────────────────────────


def _safe_read(path: Path) -> str:
    try:
        return path.read_text(errors="replace")
    except (PermissionError, OSError):
        return ""


def _normalize_name(name: str) -> str:
    """PEP 503 normalize package name."""
    return re.sub(r"[-_.]+", "-", name).lower()


def parse_requirements_txt(content: str, path: str) -> LockfileInfo:
    """Parse requirements.txt format."""
    packages: list[PackageEntry] = []
    for i, line in enumerate(content.splitlines(), 1):
        line = line.strip()
        if not line or line.startswith("#") or line.startswith("-"):
            continue

        # Handle line continuations
        if line.startswith("--"):
            continue

        # Parse: package==version [--hash=algo:digest ...]
        match = re.match(
            r"([a-zA-Z0-9][a-zA-Z0-9._-]*)"
            r"(?:\[([^\]]+)\])?"       # extras
            r"\s*==\s*([^\s;#\\]+)",   # version
            line,
        )
        if not match:
            # Unpinned dependency
            name_match = re.match(r"([a-zA-Z0-9][a-zA-Z0-9._-]*)", line)
            if name_match and not line.startswith(("http", "git+")):
                pkg = PackageEntry(
                    name=_normalize_name(name_match.group(1)),
                    version="",
                    line=i,
                )
                packages.append(pkg)
            continue

        name = _normalize_name(match.group(1))
        extras = match.group(2).split(",") if match.group(2) else []
        version = match.group(3)

        hashes: list[str] = []
        for h in re.finditer(r"--hash=(\S+)", line):
            hashes.append(h.group(1))

        pkg = PackageEntry(
            name=name, version=version, hashes=hashes,
            extras=[e.strip() for e in extras], line=i,
        )

        # Check for source URL
        url_match = re.search(r"@\s*(https?://\S+)", line)
        if url_match:
            pkg.source_url = url_match.group(1)

        packages.append(pkg)

    return LockfileInfo(format="requirements", path=path, packages=packages)


def parse_uv_lock(content: str, path: str) -> LockfileInfo:
    """Parse uv.lock format (TOML-like, simplified)."""
    packages: list[PackageEntry] = []
    current_pkg: Optional[dict] = None
    current_hashes: list[str] = []
    in_wheels = False

    for i, line in enumerate(content.splitlines(), 1):
        stripped = line.strip()

        if stripped == "[[package]]":
            # Save previous package
            if current_pkg:
                packages.append(PackageEntry(
                    name=_normalize_name(current_pkg.get("name", "")),
                    version=current_pkg.get("version", ""),
                    hashes=current_hashes,
                    source_url=current_pkg.get("source", ""),
                    line=i,
                ))
            current_pkg = {}
            current_hashes = []
            in_wheels = False
            continue

        if stripped.startswith("[[package.wheels]]") or stripped == "[[package.wheels]]":
            in_wheels = True
            continue

        if current_pkg is not None:
            # Parse key = value
            kv = re.match(r'(\w+)\s*=\s*"([^"]*)"', stripped)
            if kv:
                key, val = kv.group(1), kv.group(2)
                if key == "name" and not in_wheels:
                    current_pkg["name"] = val
                elif key == "version" and not in_wheels:
                    current_pkg["version"] = val
                elif key == "url":
                    current_pkg["source"] = val
                elif key == "hash":
                    current_hashes.append(val)

            # Also check for source.url patterns
            source_match = re.match(r'url\s*=\s*"([^"]*)"', stripped)
            if source_match and "source" not in current_pkg:
                current_pkg["source"] = source_match.group(1)

    # Last package
    if current_pkg:
        packages.append(PackageEntry(
            name=_normalize_name(current_pkg.get("name", "")),
            version=current_pkg.get("version", ""),
            hashes=current_hashes,
            source_url=current_pkg.get("source", ""),
        ))

    return LockfileInfo(format="uv", path=path, packages=packages)


def parse_poetry_lock(content: str, path: str) -> LockfileInfo:
    """Parse poetry.lock format."""
    packages: list[PackageEntry] = []
    current_pkg: Optional[dict] = None
    current_hashes: list[str] = []
    in_files = False
    in_source = False

    for i, line in enumerate(content.splitlines(), 1):
        stripped = line.strip()

        if stripped == "[[package]]":
            if current_pkg:
                packages.append(PackageEntry(
                    name=_normalize_name(current_pkg.get("name", "")),
                    version=current_pkg.get("version", ""),
                    hashes=current_hashes,
                    source_url=current_pkg.get("source_url", ""),
                    index_url=current_pkg.get("index_url", ""),
                ))
            current_pkg = {}
            current_hashes = []
            in_files = False
            in_source = False
            continue

        if stripped.startswith("[package.source]") or stripped == "[package.source]":
            in_source = True
            in_files = False
            continue

        if "[metadata.files]" in stripped or stripped.startswith("files = ["):
            in_files = True
            in_source = False
            continue

        if stripped.startswith("[") and not stripped.startswith("[["):
            in_files = False
            in_source = False

        if current_pkg is not None:
            kv = re.match(r'(\w+)\s*=\s*"([^"]*)"', stripped)
            if kv:
                key, val = kv.group(1), kv.group(2)
                if not in_files and not in_source:
                    if key == "name":
                        current_pkg["name"] = val
                    elif key == "version":
                        current_pkg["version"] = val
                if in_source:
                    if key == "url":
                        current_pkg["index_url"] = val
                    elif key == "reference":
                        current_pkg["source_url"] = val

            # Hash extraction from files entries
            hash_match = re.search(r'hash\s*=\s*"([^"]+)"', stripped)
            if hash_match:
                current_hashes.append(hash_match.group(1))
            # Also {file = "...", hash = "..."}
            hash_match2 = re.search(r'hash\s*=\s*"(sha\d+:[a-f0-9]+)"', stripped)
            if hash_match2 and hash_match2.group(1) not in current_hashes:
                current_hashes.append(hash_match2.group(1))

    if current_pkg:
        packages.append(PackageEntry(
            name=_normalize_name(current_pkg.get("name", "")),
            version=current_pkg.get("version", ""),
            hashes=current_hashes,
            source_url=current_pkg.get("source_url", ""),
            index_url=current_pkg.get("index_url", ""),
        ))

    return LockfileInfo(format="poetry", path=path, packages=packages)


def parse_pipfile_lock(content: str, path: str) -> LockfileInfo:
    """Parse Pipfile.lock (JSON)."""
    packages: list[PackageEntry] = []
    try:
        data = json.loads(content)
    except json.JSONDecodeError:
        return LockfileInfo(format="pipfile", path=path)

    for section in ("default", "develop"):
        pkgs = data.get(section, {})
        for name, info in pkgs.items():
            if not isinstance(info, dict):
                continue
            version = info.get("version", "").lstrip("=")
            hashes = info.get("hashes", [])
            index = info.get("index", "")

            packages.append(PackageEntry(
                name=_normalize_name(name),
                version=version,
                hashes=hashes,
                index_url=index,
            ))

    return LockfileInfo(format="pipfile", path=path, packages=packages)


def parse_pylock_toml(content: str, path: str) -> LockfileInfo:
    """Parse pylock.toml (PEP 751) — simplified TOML parsing."""
    packages: list[PackageEntry] = []
    current_pkg: Optional[dict] = None
    current_hashes: list[str] = []

    for i, line in enumerate(content.splitlines(), 1):
        stripped = line.strip()

        if stripped == "[[packages]]":
            if current_pkg:
                packages.append(PackageEntry(
                    name=_normalize_name(current_pkg.get("name", "")),
                    version=current_pkg.get("version", ""),
                    hashes=current_hashes,
                    source_url=current_pkg.get("url", ""),
                ))
            current_pkg = {}
            current_hashes = []
            continue

        if current_pkg is not None:
            kv = re.match(r'(\w+)\s*=\s*"([^"]*)"', stripped)
            if kv:
                key, val = kv.group(1), kv.group(2)
                if key in ("name", "version", "url"):
                    current_pkg[key] = val

            # Hashes in [[packages.hashes]]
            hash_match = re.match(r'(sha\d+)\s*=\s*"([a-f0-9]+)"', stripped)
            if hash_match:
                current_hashes.append(f"{hash_match.group(1)}:{hash_match.group(2)}")

    if current_pkg:
        packages.append(PackageEntry(
            name=_normalize_name(current_pkg.get("name", "")),
            version=current_pkg.get("version", ""),
            hashes=current_hashes,
            source_url=current_pkg.get("url", ""),
        ))

    return LockfileInfo(format="pylock", path=path, packages=packages)


def detect_and_parse(filepath: Path) -> Optional[LockfileInfo]:
    """Auto-detect lockfile format and parse."""
    content = _safe_read(filepath)
    if not content:
        return None

    name = filepath.name.lower()

    if name == "pipfile.lock":
        return parse_pipfile_lock(content, str(filepath))
    elif name == "poetry.lock":
        return parse_poetry_lock(content, str(filepath))
    elif name == "uv.lock":
        return parse_uv_lock(content, str(filepath))
    elif name.startswith("pylock") and name.endswith(".toml"):
        return parse_pylock_toml(content, str(filepath))
    elif name in ("requirements.txt", "requirements-lock.txt",
                   "requirements.lock", "constraints.txt"):
        return parse_requirements_txt(content, str(filepath))
    elif name.endswith(".txt") and "requirements" in name.lower():
        return parse_requirements_txt(content, str(filepath))
    else:
        # Try to auto-detect
        if content.strip().startswith("{"):
            return parse_pipfile_lock(content, str(filepath))
        elif "[[package]]" in content:
            if "[[package.wheels]]" in content or 'resolution-markers' in content:
                return parse_uv_lock(content, str(filepath))
            else:
                return parse_poetry_lock(content, str(filepath))
        elif "[[packages]]" in content:
            return parse_pylock_toml(content, str(filepath))
        else:
            return parse_requirements_txt(content, str(filepath))


# ── Rules ────────────────────────────────────────────────────────────────────


def check_la01_missing_hashes(info: LockfileInfo) -> list[Finding]:
    """LA01: Check for packages without hash verification."""
    findings: list[Finding] = []

    pkgs_with_hashes = sum(1 for p in info.packages if p.hashes)
    pkgs_without = [p for p in info.packages if not p.hashes and p.version]

    if info.format == "requirements":
        # requirements.txt: hashes are opt-in, so flag if SOME have hashes but not all
        if pkgs_with_hashes > 0 and pkgs_without:
            for pkg in pkgs_without[:10]:  # Cap findings
                findings.append(Finding(
                    rule="LA01", severity="high",
                    message=f"Package missing hash: {pkg.name}=={pkg.version}",
                    path=info.path, package=pkg.name,
                    fix=f"Add --hash for {pkg.name} (use: pip hash <wheel-file>)",
                ))
        elif pkgs_with_hashes == 0 and len(info.packages) > 0:
            findings.append(Finding(
                rule="LA01", severity="medium",
                message=f"No hashes in lockfile ({len(info.packages)} packages)",
                path=info.path,
                fix="Add hashes with: pip install --require-hashes or use a tool that generates them",
            ))
    else:
        # Structured lockfiles should always have hashes
        if pkgs_without and info.format in ("pipfile", "pylock"):
            for pkg in pkgs_without[:10]:
                findings.append(Finding(
                    rule="LA01", severity="high",
                    message=f"Package missing hash: {pkg.name}=={pkg.version}",
                    path=info.path, package=pkg.name,
                    fix=f"Regenerate lockfile to include hashes for {pkg.name}",
                ))

    return findings


def check_la02_mixed_hash_algorithms(info: LockfileInfo) -> list[Finding]:
    """LA02: Check for mixed hash algorithms."""
    findings: list[Finding] = []

    all_algos: set[str] = set()
    for pkg in info.packages:
        for h in pkg.hashes:
            if ":" in h:
                algo = h.split(":")[0]
                all_algos.add(algo)

    if len(all_algos) > 1:
        findings.append(Finding(
            rule="LA02", severity="medium",
            message=f"Mixed hash algorithms: {', '.join(sorted(all_algos))}",
            path=info.path,
            fix="Use a consistent hash algorithm (sha256 recommended)",
        ))

    # Flag weak algorithms
    weak_algos = all_algos & {"md5", "sha1"}
    if weak_algos:
        findings.append(Finding(
            rule="LA02", severity="high",
            message=f"Weak hash algorithm(s): {', '.join(sorted(weak_algos))}",
            path=info.path,
            fix="Use sha256 instead of weak hash algorithms",
        ))

    return findings


def check_la03_http_sources(info: LockfileInfo) -> list[Finding]:
    """LA03: Check for HTTP (non-HTTPS) package sources."""
    findings: list[Finding] = []

    for pkg in info.packages:
        for url in (pkg.source_url, pkg.index_url):
            if url and url.startswith("http://"):
                findings.append(Finding(
                    rule="LA03", severity="critical",
                    message=f"HTTP (non-HTTPS) source for {pkg.name}: {url[:60]}",
                    path=info.path, package=pkg.name,
                    fix="Use HTTPS for all package sources",
                ))
                break

    return findings


def check_la04_unpinned_versions(info: LockfileInfo) -> list[Finding]:
    """LA04: Check for unpinned or loosely pinned packages."""
    findings: list[Finding] = []

    if info.format != "requirements":
        return findings  # Structured lockfiles are always pinned

    for pkg in info.packages:
        if not pkg.version:
            findings.append(Finding(
                rule="LA04", severity="high",
                message=f"Unpinned package: {pkg.name}",
                path=info.path, package=pkg.name,
                fix=f"Pin {pkg.name} to a specific version: {pkg.name}==X.Y.Z",
            ))

    return findings


def check_la05_duplicate_packages(info: LockfileInfo) -> list[Finding]:
    """LA05: Check for duplicate package entries."""
    findings: list[Finding] = []

    seen: dict[str, list[str]] = {}
    for pkg in info.packages:
        norm = _normalize_name(pkg.name)
        seen.setdefault(norm, []).append(pkg.version)

    for name, versions in seen.items():
        if len(versions) > 1:
            unique_versions = list(set(v for v in versions if v))
            if len(unique_versions) > 1:
                findings.append(Finding(
                    rule="LA05", severity="high",
                    message=f"Duplicate package with different versions: {name} ({', '.join(unique_versions)})",
                    path=info.path, package=name,
                    fix="Resolve version conflict and regenerate lockfile",
                ))
            elif len(unique_versions) == 1 and len(versions) > 1:
                findings.append(Finding(
                    rule="LA05", severity="low",
                    message=f"Duplicate entry for {name}=={unique_versions[0]}",
                    path=info.path, package=name,
                    fix="Remove duplicate entry",
                ))

    return findings


def check_la06_suspicious_sources(info: LockfileInfo) -> list[Finding]:
    """LA06: Check for suspicious package source URLs."""
    findings: list[Finding] = []

    trusted_hosts = {
        "pypi.org", "files.pythonhosted.org", "pypi.python.org",
        "registry.npmjs.org",
    }
    suspicious_patterns = [
        (r"githubusercontent\.com/.*\.whl", "GitHub raw wheel download"),
        (r"\.s3\.amazonaws\.com/", "S3 bucket source"),
        (r"pastebin\.com", "Pastebin source"),
        (r"transfer\.sh", "Transfer.sh source"),
        (r"ngrok", "ngrok tunnel source"),
        (r"localhost|127\.0\.0\.1|0\.0\.0\.0", "Localhost source"),
        (r"\d+\.\d+\.\d+\.\d+", "IP address source"),
    ]

    for pkg in info.packages:
        for url in (pkg.source_url, pkg.index_url):
            if not url:
                continue

            # Check against suspicious patterns
            for pattern, desc in suspicious_patterns:
                if re.search(pattern, url):
                    findings.append(Finding(
                        rule="LA06", severity="high",
                        message=f"Suspicious source for {pkg.name}: {desc}",
                        path=info.path, package=pkg.name,
                        detail=f"URL: {url[:80]}",
                        fix="Use only trusted package indexes (pypi.org)",
                    ))
                    break

    return findings


def check_la07_dependency_confusion(info: LockfileInfo, content: str) -> list[Finding]:
    """LA07: Check for dependency confusion risks (multiple indexes)."""
    findings: list[Finding] = []

    # requirements.txt: --index-url and --extra-index-url
    if info.format == "requirements":
        index_urls = re.findall(r"--(?:extra-)?index-url\s+(\S+)", content)
        if len(set(index_urls)) > 1:
            findings.append(Finding(
                rule="LA07", severity="high",
                message=f"Multiple package indexes detected ({len(set(index_urls))} unique)",
                path=info.path,
                detail="Dependency confusion: attacker can register same package name on public index",
                fix="Use --index-url for ONE index. For private packages, "
                    "use a proxy that merges public and private.",
            ))
        extra_indexes = re.findall(r"--extra-index-url\s+(\S+)", content)
        if extra_indexes:
            findings.append(Finding(
                rule="LA07", severity="medium",
                message=f"Using --extra-index-url (dependency confusion risk)",
                path=info.path,
                detail=f"Extra indexes: {', '.join(extra_indexes[:3])}",
                fix="Replace --extra-index-url with a single --index-url pointing to a proxy index",
            ))

    # poetry.lock / pyproject.toml: multiple sources
    if info.format == "poetry":
        sources = set()
        for pkg in info.packages:
            if pkg.index_url:
                sources.add(pkg.index_url)
        if len(sources) > 1:
            findings.append(Finding(
                rule="LA07", severity="medium",
                message=f"Multiple package sources in poetry.lock ({len(sources)} unique)",
                path=info.path,
                detail=f"Sources: {', '.join(list(sources)[:3])}",
                fix="Consolidate to a single package source to prevent dependency confusion",
            ))

    return findings


def check_la08_stale_lockfile(info: LockfileInfo, project_dir: Path) -> list[Finding]:
    """LA08: Check if lockfile might be stale vs pyproject.toml/requirements.in."""
    findings: list[Finding] = []

    # Check pyproject.toml modification time vs lockfile
    lockfile_path = Path(info.path)
    pyproject = project_dir / "pyproject.toml"
    requirements_in = project_dir / "requirements.in"

    source_file = None
    if pyproject.is_file():
        source_file = pyproject
    elif requirements_in.is_file():
        source_file = requirements_in

    if source_file and lockfile_path.is_file():
        try:
            source_mtime = source_file.stat().st_mtime
            lock_mtime = lockfile_path.stat().st_mtime
            if source_mtime > lock_mtime:
                findings.append(Finding(
                    rule="LA08", severity="medium",
                    message=f"Lockfile may be stale ({source_file.name} is newer)",
                    path=info.path,
                    fix=f"Regenerate lockfile: the source ({source_file.name}) was modified after the lockfile",
                ))
        except OSError:
            pass

    return findings


def check_la09_private_package_names(info: LockfileInfo) -> list[Finding]:
    """LA09: Check for packages with names suggesting internal/private packages."""
    findings: list[Finding] = []

    internal_patterns = [
        re.compile(r"^internal[-_]"),
        re.compile(r"^private[-_]"),
        re.compile(r"^corp[-_]"),
        re.compile(r"^company[-_]"),
        re.compile(r"[-_]internal$"),
        re.compile(r"[-_]private$"),
    ]

    for pkg in info.packages:
        for pattern in internal_patterns:
            if pattern.search(pkg.name):
                # Only flag if sourced from public PyPI
                if not pkg.index_url or "pypi.org" in pkg.index_url:
                    findings.append(Finding(
                        rule="LA09", severity="medium",
                        message=f"Package name suggests internal/private: {pkg.name}",
                        path=info.path, package=pkg.name,
                        detail="Internal packages fetched from public PyPI could be dependency confusion targets",
                        fix="Ensure private packages come from a private index, not public PyPI",
                    ))
                break

    return findings


def check_la10_git_dependencies(info: LockfileInfo, content: str) -> list[Finding]:
    """LA10: Check for git-sourced dependencies (mutable, unverified)."""
    findings: list[Finding] = []

    # requirements.txt: git+https://... or git+ssh://...
    git_deps = re.findall(r"(git\+(?:https?|ssh)://[^\s#]+)", content)
    for dep in git_deps:
        # Check if pinned to a commit hash
        if re.search(r"@[a-f0-9]{40}", dep):
            findings.append(Finding(
                rule="LA10", severity="info",
                message=f"Git dependency (pinned to commit): {dep[:60]}",
                path=info.path,
                fix="Consider publishing to PyPI or a private index instead of using git deps",
            ))
        elif re.search(r"@[a-f0-9]{7,39}", dep):
            findings.append(Finding(
                rule="LA10", severity="low",
                message=f"Git dependency (short hash, may be ambiguous): {dep[:60]}",
                path=info.path,
                fix="Use full 40-char commit hash for git dependencies",
            ))
        else:
            findings.append(Finding(
                rule="LA10", severity="high",
                message=f"Git dependency not pinned to commit: {dep[:60]}",
                path=info.path,
                detail="Branch/tag references are mutable — an attacker could force-push malicious code",
                fix="Pin git dependency to a specific commit hash",
            ))

    return findings


# ── Main Scan Logic ──────────────────────────────────────────────────────────

RULES_DESC: dict[str, str] = {
    "LA01": "Missing hashes",
    "LA02": "Mixed/weak hash algorithms",
    "LA03": "HTTP (non-HTTPS) sources",
    "LA04": "Unpinned versions",
    "LA05": "Duplicate packages",
    "LA06": "Suspicious source URLs",
    "LA07": "Dependency confusion (multiple indexes)",
    "LA08": "Stale lockfile",
    "LA09": "Private package name on public index",
    "LA10": "Git dependencies",
}


def scan_lockfile(filepath: Path, project_dir: Optional[Path] = None,
                  ignore_rules: set[str] | None = None,
                  severity_filter: str | None = None) -> ScanResult:
    """Scan a single lockfile."""
    content = _safe_read(filepath)
    if not content:
        return ScanResult(findings=[Finding(
            rule="ERR", severity="high",
            message=f"Could not read lockfile: {filepath}",
        )])

    info = detect_and_parse(filepath)
    if not info:
        return ScanResult()

    ignore = ignore_rules or set()
    findings: list[Finding] = []
    proj_dir = project_dir or filepath.parent

    if "LA01" not in ignore:
        findings.extend(check_la01_missing_hashes(info))
    if "LA02" not in ignore:
        findings.extend(check_la02_mixed_hash_algorithms(info))
    if "LA03" not in ignore:
        findings.extend(check_la03_http_sources(info))
    if "LA04" not in ignore:
        findings.extend(check_la04_unpinned_versions(info))
    if "LA05" not in ignore:
        findings.extend(check_la05_duplicate_packages(info))
    if "LA06" not in ignore:
        findings.extend(check_la06_suspicious_sources(info))
    if "LA07" not in ignore:
        findings.extend(check_la07_dependency_confusion(info, content))
    if "LA08" not in ignore:
        findings.extend(check_la08_stale_lockfile(info, proj_dir))
    if "LA09" not in ignore:
        findings.extend(check_la09_private_package_names(info))
    if "LA10" not in ignore:
        findings.extend(check_la10_git_dependencies(info, content))

    # Apply severity filter
    if severity_filter:
        threshold = SEVERITY_ORDER.get(severity_filter, 4)
        findings = [f for f in findings if SEVERITY_ORDER.get(f.severity, 4) <= threshold]

    # Sort and deduplicate
    findings.sort(key=lambda f: (SEVERITY_ORDER.get(f.severity, 4), f.rule))
    seen: set[tuple[str, str, str]] = set()
    unique: list[Finding] = []
    for f in findings:
        key = (f.rule, f.package, f.message)
        if key not in seen:
            seen.add(key)
            unique.append(f)

    score, grade = _calculate_score(unique)

    return ScanResult(
        findings=unique,
        score=score,
        grade=grade,
        files_scanned=1,
        packages_scanned=len(info.packages),
        lockfile_format=info.format,
    )


def scan_project(project_dir: Path, **kwargs) -> ScanResult:
    """Auto-detect and scan lockfiles in a project."""
    lockfile_names = [
        "uv.lock", "poetry.lock", "Pipfile.lock",
        "requirements.txt", "requirements-lock.txt", "requirements.lock",
    ]
    # Also check for pylock*.toml
    pylock_files = list(project_dir.glob("pylock*.toml"))

    all_findings: list[Finding] = []
    files_scanned = 0
    total_packages = 0
    fmt = ""

    for name in lockfile_names:
        fpath = project_dir / name
        if fpath.is_file():
            result = scan_lockfile(fpath, project_dir=project_dir, **kwargs)
            all_findings.extend(result.findings)
            files_scanned += result.files_scanned
            total_packages += result.packages_scanned
            if not fmt:
                fmt = result.lockfile_format

    for fpath in pylock_files:
        result = scan_lockfile(fpath, project_dir=project_dir, **kwargs)
        all_findings.extend(result.findings)
        files_scanned += result.files_scanned
        total_packages += result.packages_scanned
        if not fmt:
            fmt = result.lockfile_format

    if files_scanned == 0:
        return ScanResult(findings=[Finding(
            rule="ERR", severity="info",
            message="No lockfiles found in project directory",
            path=str(project_dir),
            fix="Generate a lockfile: pip freeze > requirements.txt, uv lock, poetry lock, etc.",
        )], files_scanned=0)

    # Deduplicate
    all_findings.sort(key=lambda f: (SEVERITY_ORDER.get(f.severity, 4), f.rule))
    seen: set[tuple[str, str, str]] = set()
    unique: list[Finding] = []
    for f in all_findings:
        key = (f.rule, f.package, f.message)
        if key not in seen:
            seen.add(key)
            unique.append(f)

    score, grade = _calculate_score(unique)
    return ScanResult(
        findings=unique, score=score, grade=grade,
        files_scanned=files_scanned, packages_scanned=total_packages,
        lockfile_format=fmt,
    )


def _calculate_score(findings: list[Finding]) -> tuple[int, str]:
    penalty = sum(SEVERITY_WEIGHT.get(f.severity, 0) for f in findings)
    score = max(0, 100 - penalty)
    if score >= 95:
        grade = "A+"
    elif score >= 90:
        grade = "A"
    elif score >= 80:
        grade = "B"
    elif score >= 70:
        grade = "C"
    elif score >= 60:
        grade = "D"
    else:
        grade = "F"
    return score, grade


# ── Formatting ───────────────────────────────────────────────────────────────

SEV_COLORS = {
    "critical": "\033[91m", "high": "\033[93m", "medium": "\033[33m",
    "low": "\033[36m", "info": "\033[90m",
}
RESET = "\033[0m"
BOLD = "\033[1m"
GRADE_COLORS = {
    "A+": "\033[92m", "A": "\033[92m", "B": "\033[93m",
    "C": "\033[33m", "D": "\033[91m", "F": "\033[91m",
}


def format_results(result: ScanResult, show_fix: bool = False, use_color: bool = True) -> str:
    lines: list[str] = []
    b = BOLD if use_color else ""
    r = RESET if use_color else ""
    gc = GRADE_COLORS.get(result.grade, "") if use_color else ""

    fmt_label = f" ({result.lockfile_format})" if result.lockfile_format else ""
    lines.append(f"\n{b}🔒 lockaudit — Lockfile Security & Integrity{fmt_label}{r}")
    lines.append(f"{'─' * 55}")

    if not result.findings:
        lines.append(f"\n  {b}✅ Lockfile integrity verified!{r}")
    else:
        for f in result.findings:
            sc = SEV_COLORS.get(f.severity, "") if use_color else ""
            sev = f.severity.upper().ljust(8)
            lines.append(f"  {sc}{sev}{r} [{b}{f.rule}{r}] {f.message}")
            if f.detail:
                lines.append(f"           {sc}│{r} {f.detail}")
            if show_fix and f.fix:
                lines.append(f"           {sc}⚡{r} Fix: {f.fix}")

    lines.append(f"\n{'─' * 55}")
    lines.append(
        f"  Score: {gc}{b}{result.score}/100{r}  "
        f"Grade: {gc}{b}{result.grade}{r}  "
        f"Findings: {b}{len(result.findings)}{r}  "
        f"Packages: {result.packages_scanned}  "
        f"Files: {result.files_scanned}"
    )

    sev_counts: dict[str, int] = {}
    for f in result.findings:
        sev_counts[f.severity] = sev_counts.get(f.severity, 0) + 1
    if sev_counts:
        parts = []
        for sev in ["critical", "high", "medium", "low", "info"]:
            if sev in sev_counts:
                color = SEV_COLORS.get(sev, "") if use_color else ""
                parts.append(f"{color}{sev_counts[sev]} {sev}{r}")
        lines.append(f"  Breakdown: {', '.join(parts)}")

    lines.append("")
    return "\n".join(lines)


def format_json(result: ScanResult) -> str:
    return json.dumps({
        "tool": "lockaudit",
        "version": __version__,
        "score": result.score,
        "grade": result.grade,
        "findings_count": len(result.findings),
        "files_scanned": result.files_scanned,
        "packages_scanned": result.packages_scanned,
        "lockfile_format": result.lockfile_format,
        "findings": [
            {
                "rule": f.rule, "severity": f.severity,
                "message": f.message, "path": f.path,
                "package": f.package, "fix": f.fix, "detail": f.detail,
            }
            for f in result.findings
        ],
    }, indent=2)


# ── CLI ──────────────────────────────────────────────────────────────────────


def main() -> int:
    parser = argparse.ArgumentParser(
        prog="lockaudit",
        description="Python Lockfile Security & Integrity Auditor — "
                    "check lockfile structure, hashes, sources, and "
                    "dependency confusion risks. No network required.",
    )
    parser.add_argument(
        "path", nargs="?", default=".",
        help="Lockfile or project directory to scan (default: .)",
    )
    parser.add_argument("--check", action="store_true", help="CI mode: exit 1 if score < threshold")
    parser.add_argument("--threshold", type=int, default=70, help="Min score (default: 70)")
    parser.add_argument("--json", action="store_true", dest="json_output", help="JSON output")
    parser.add_argument("--severity", choices=["critical", "high", "medium", "low", "info"])
    parser.add_argument("--ignore", type=str, help="Comma-separated rules to ignore")
    parser.add_argument("--fix", action="store_true", help="Show fix suggestions")
    parser.add_argument("--no-color", action="store_true", help="Disable colors")
    parser.add_argument("--list-rules", action="store_true", help="List all rules")
    parser.add_argument("--version", action="version", version=f"lockaudit {__version__}")

    args = parser.parse_args()

    if args.list_rules:
        print(f"\n{'Rule':<8} {'Description'}")
        print(f"{'─' * 8} {'─' * 50}")
        for rule_id, desc in RULES_DESC.items():
            print(f"{rule_id:<8} {desc}")
        print()
        return 0

    target = Path(args.path)
    ignore = set(args.ignore.split(",")) if args.ignore else None
    use_color = not args.no_color and not args.json_output and sys.stdout.isatty()

    if target.is_file():
        result = scan_lockfile(target, ignore_rules=ignore, severity_filter=args.severity)
    elif target.is_dir():
        result = scan_project(target, ignore_rules=ignore, severity_filter=args.severity)
    else:
        print(f"Error: {target} not found", file=sys.stderr)
        return 1

    if args.json_output:
        print(format_json(result))
    else:
        print(format_results(result, show_fix=args.fix, use_color=use_color))

    if args.check and result.score < args.threshold:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
