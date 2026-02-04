# lockaudit

**Python Lockfile Security & Integrity Auditor** — statically check lockfile structure, hashes, sources, and dependency confusion risks. No network required.

pip-audit and uv-secure query vulnerability databases. **lockaudit checks the lockfile itself** — missing hashes, HTTP sources, duplicate entries, dependency confusion, suspicious URLs, and more.

Zero dependencies. Python 3.9+. Works offline.

## Supported Formats

- **requirements.txt** (with hashes/pinning)
- **uv.lock** (Astral)
- **poetry.lock** (Poetry)
- **Pipfile.lock** (Pipenv)
- **pylock.toml** (PEP 751)

## Quick Start

```bash
# Auto-detect lockfiles in current project
python lockaudit.py

# Scan specific lockfile
python lockaudit.py uv.lock
python lockaudit.py requirements.txt

# CI mode (exit 1 if issues found)
python lockaudit.py --check

# Show fixes
python lockaudit.py --fix

# JSON output
python lockaudit.py --json
```

## What It Checks

| Rule | Category | What It Detects |
|------|----------|-----------------|
| LA01 | Missing hashes | Packages without hash verification (full or partial) |
| LA02 | Hash algorithms | Mixed algorithms, weak (MD5/SHA1) hashes |
| LA03 | HTTP sources | Non-HTTPS package sources (MITM risk) |
| LA04 | Unpinned versions | Dependencies without exact version pins |
| LA05 | Duplicates | Same package listed with different versions |
| LA06 | Suspicious URLs | S3 buckets, pastebin, ngrok, IP addresses, localhost |
| LA07 | Dep confusion | Multiple indexes, --extra-index-url (confusion attack vector) |
| LA08 | Stale lockfile | Lockfile older than pyproject.toml/requirements.in |
| LA09 | Private names | Internal-looking package names on public PyPI |
| LA10 | Git dependencies | Unpinned git refs, mutable branches/tags |

## Example Output

```
🔒 lockaudit — Lockfile Security & Integrity (requirements)
───────────────────────────────────────────────────────
  HIGH     [LA01] Package missing hash: flask==3.0.0
  HIGH     [LA04] Unpinned package: celery
  HIGH     [LA10] Git dependency not pinned to commit: git+https://...@main
           │ Branch/tag references are mutable — an attacker could force-push
  MEDIUM   [LA07] Using --extra-index-url (dependency confusion risk)
  MEDIUM   [LA09] Package name suggests internal/private: corp-logging

───────────────────────────────────────────────────────
  Score: 50/100  Grade: F  Findings: 5  Packages: 12  Files: 1
  Breakdown: 3 high, 2 medium
```

## How It Differs From pip-audit / uv-secure

| Feature | lockaudit | pip-audit | uv-secure |
|---------|-----------|-----------|-----------|
| Network required | ❌ No | ✅ Yes | ✅ Yes |
| Checks known CVEs | ❌ | ✅ | ✅ |
| Hash integrity | ✅ | ❌ | ❌ |
| Dependency confusion | ✅ | ❌ | ❌ |
| Source URL audit | ✅ | ❌ | ❌ |
| Duplicate detection | ✅ | ❌ | ❌ |
| Stale lockfile | ✅ | ❌ | ❌ |
| Git dep pinning | ✅ | ❌ | ❌ |
| uv.lock support | ✅ | ❌ | ✅ |
| pylock.toml (PEP 751) | ✅ | ❌ | ❌ |
| Zero dependencies | ✅ | ❌ | ❌ |

**Use lockaudit alongside pip-audit/uv-secure** — they're complementary. lockaudit checks structure; they check for known vulnerabilities.

## CI Integration

```yaml
# GitHub Actions
- name: Lockfile integrity check
  run: python lockaudit.py --check --threshold 80
```

## Options

```
PATH               Lockfile or project directory (default: .)
--check            CI mode: exit 1 if score below threshold
--threshold N      Minimum score (default: 70)
--json             JSON output
--severity LEVEL   Filter: critical, high, medium, low, info
--ignore LA01,LA07 Skip specific rules
--fix              Show fix suggestions
--no-color         Disable colors
--list-rules       Show all rules
```

## License

MIT
