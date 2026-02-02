# lockaudit

Package Lock File Security Auditor — find supply chain risks hiding in your lock files.

Lock files are the ground truth for what gets installed. They're also a blind spot: malicious registries, install scripts, typosquatting, HTTP URLs, and missing integrity hashes all hide in plain sight. lockaudit checks them all, across multiple ecosystems, with no dependencies.

## Supported Lock Files

| File | Ecosystem | Versions |
|------|-----------|----------|
| `package-lock.json` | npm | v1, v2, v3 |
| `yarn.lock` | Yarn | v1, berry |
| `poetry.lock` | Poetry (Python) | v2 |
| `Pipfile.lock` | Pipenv (Python) | — |
| `Cargo.lock` | Cargo (Rust) | — |
| `go.sum` | Go modules | — |

## Features

- **14 security rules**: install scripts, non-standard registries, git/URL deps, integrity hashes, HTTP URLs, typosquatting, suspicious names, and more
- **Cross-ecosystem**: one tool for npm, Yarn, Python, Rust, and Go
- **Typosquatting detection**: Damerau-Levenshtein distance against 150+ popular packages per ecosystem
- **A-F grading** with 100-point scoring
- **CI mode**: `--check B` exits 1 if grade drops below threshold
- **JSON output** for automation
- **Auto-detection**: run in a directory and it finds all lock files
- **Zero dependencies**: Python 3.9+ stdlib only, single file

## Installation

```bash
curl -O https://raw.githubusercontent.com/kriskimmerle/lockaudit/main/lockaudit.py
chmod +x lockaudit.py
```

## Usage

```bash
# Auto-detect lock files in current directory
python3 lockaudit.py

# Audit a specific lock file
python3 lockaudit.py package-lock.json

# Show fix suggestions
python3 lockaudit.py --verbose

# JSON output
python3 lockaudit.py --json

# CI mode: fail if grade below B
python3 lockaudit.py --check B

# Only errors and warnings
python3 lockaudit.py --severity warning

# Skip specific rules
python3 lockaudit.py --ignore LK001,LK009

# List all rules
python3 lockaudit.py --list-rules
```

## What It Checks

| Rule | Severity | What |
|------|----------|------|
| LK001 | WARNING | Install scripts (hasInstallScript) — runs arbitrary code on install |
| LK002 | ERROR | Non-standard registry — package from unknown source |
| LK003 | WARNING | Git dependency — not from a registry |
| LK004 | WARNING | URL/tarball dependency — direct download |
| LK005 | WARNING | Weak integrity hash (SHA-1 instead of SHA-512) |
| LK006 | ERROR | Missing integrity hash — can't verify authenticity |
| LK007 | ERROR | HTTP resolved URL — vulnerable to MITM |
| LK008 | WARNING | Typosquatting candidate — name similar to popular package |
| LK009 | INFO | Duplicate versions — same package at multiple versions |
| LK010 | WARNING | File protocol dependency — local filesystem |
| LK011 | ERROR | Known suspicious pattern — matches malicious naming |
| LK012 | INFO | Deprecated lockfile version — missing security metadata |
| LK013 | INFO | Empty/trivial lock file |
| LK014 | ERROR | Scoped package from non-standard registry |

## Example Output

```
lockaudit v1.0.0 — Package Lock File Security Auditor

Source: package-lock.json
Format: npm package-lock.json v3
Packages: 847
Grade: C (72/100)

  ❌ [ERROR] evil-logger@1.0.0
     Package name matches known suspicious pattern

  ⚠️  [WARNING] chak@1.2.0
     Name similar to popular package 'chalk' (distance: 1)

  ⚠️  [WARNING] node-gyp@9.4.0
     Package has install scripts (hasInstallScript: true)

────────────────────────────────────────────────────────────
Summary: 1 error, 2 warnings
```

## CI Integration

```yaml
- name: Audit lock files
  run: python3 lockaudit.py --check B
```

## Why This Exists

[lockfile-lint](https://github.com/lirantal/lockfile-lint) (Node.js) exists for npm/yarn only. Nothing covers Python, Rust, and Go lock files. Nothing does cross-ecosystem typosquatting detection. And requiring Node.js to audit a Python lock file is ironic.

## License

MIT
