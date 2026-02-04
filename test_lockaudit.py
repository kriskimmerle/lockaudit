#!/usr/bin/env python3
"""Tests for lockaudit — Lockfile Security & Integrity Auditor."""

import json
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import lockaudit


def _scan(filename: str, content: str, **kwargs) -> lockaudit.ScanResult:
    with tempfile.TemporaryDirectory() as tmp:
        fpath = Path(tmp) / filename
        fpath.write_text(content)
        return lockaudit.scan_lockfile(fpath, project_dir=Path(tmp), **kwargs)


def test_la01_missing_hashes_partial():
    """LA01: Mixed hashed/unhashed packages in requirements.txt."""
    result = _scan("requirements.txt", """
requests==2.31.0 --hash=sha256:abcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890
flask==3.0.0
""")
    la01 = [f for f in result.findings if f.rule == "LA01"]
    assert la01, "Expected LA01 findings for missing hashes"
    assert any("flask" in f.message for f in la01)
    print("  ✅ LA01 — missing hashes (partial) detected")


def test_la01_no_hashes():
    """LA01: No hashes at all."""
    result = _scan("requirements.txt", """
requests==2.31.0
flask==3.0.0
django==5.0.0
""")
    la01 = [f for f in result.findings if f.rule == "LA01"]
    assert la01, "Expected LA01 finding for no hashes"
    print("  ✅ LA01 — no hashes detected")


def test_la02_mixed_algorithms():
    """LA02: Mixed hash algorithms."""
    result = _scan("requirements.txt", """
requests==2.31.0 --hash=sha256:abc123 --hash=md5:def456
flask==3.0.0 --hash=sha1:ghi789
""")
    la02 = [f for f in result.findings if f.rule == "LA02"]
    assert la02, "Expected LA02 for mixed algorithms"
    weak = [f for f in la02 if "weak" in f.message.lower()]
    assert weak, "Expected weak algorithm warning"
    print("  ✅ LA02 — mixed/weak hash algorithms detected")


def test_la03_http_sources():
    """LA03: HTTP sources."""
    result = _scan("requirements.txt", """
--index-url http://insecure-pypi.example.com/simple/
requests==2.31.0
""")
    # The HTTP URL is in --index-url, not per-package. Let's test with a direct URL.
    result2 = _scan("Pipfile.lock", json.dumps({
        "default": {
            "evil-pkg": {
                "version": "==1.0.0",
                "hashes": ["sha256:abc"],
                "index": "http://evil.example.com/simple/",
            }
        }
    }))
    la03 = [f for f in result2.findings if f.rule == "LA03"]
    assert la03, "Expected LA03 for HTTP source"
    print("  ✅ LA03 — HTTP sources detected")


def test_la04_unpinned():
    """LA04: Unpinned packages."""
    result = _scan("requirements.txt", """
requests
flask>=3.0
django
""")
    la04 = [f for f in result.findings if f.rule == "LA04"]
    assert len(la04) >= 2, f"Expected ≥2 unpinned findings, got {len(la04)}"
    print("  ✅ LA04 — unpinned packages detected")


def test_la05_duplicates():
    """LA05: Duplicate packages."""
    result = _scan("requirements.txt", """
requests==2.31.0
flask==3.0.0
requests==2.28.0
""")
    la05 = [f for f in result.findings if f.rule == "LA05"]
    assert la05, "Expected LA05 for duplicates"
    assert any("different versions" in f.message for f in la05)
    print("  ✅ LA05 — duplicate packages detected")


def test_la06_suspicious_sources():
    """LA06: Suspicious source URLs."""
    result = _scan("Pipfile.lock", json.dumps({
        "default": {
            "evil-pkg": {
                "version": "==1.0.0",
                "hashes": ["sha256:abc"],
                "index": "https://192.168.1.100/simple/",
            }
        }
    }))
    la06 = [f for f in result2.findings if f.rule == "LA06"] if False else \
           [f for f in result.findings if f.rule == "LA06"]
    assert la06, "Expected LA06 for IP address source"
    print("  ✅ LA06 — suspicious sources detected")


def test_la07_dependency_confusion():
    """LA07: Multiple indexes / extra-index-url."""
    result = _scan("requirements.txt", """
--index-url https://pypi.org/simple/
--extra-index-url https://internal.corp.com/simple/
requests==2.31.0
flask==3.0.0
""")
    la07 = [f for f in result.findings if f.rule == "LA07"]
    assert la07, "Expected LA07 for dependency confusion"
    print("  ✅ LA07 — dependency confusion risk detected")


def test_la09_private_names():
    """LA09: Private-looking package names."""
    result = _scan("requirements.txt", """
internal-auth==1.0.0
corp-logging==2.0.0
requests==2.31.0
""")
    la09 = [f for f in result.findings if f.rule == "LA09"]
    assert len(la09) >= 2, f"Expected ≥2 LA09 findings, got {len(la09)}"
    print("  ✅ LA09 — private package names detected")


def test_la10_git_deps():
    """LA10: Git dependencies."""
    result = _scan("requirements.txt", """
requests==2.31.0
git+https://github.com/user/repo@main
git+https://github.com/user/repo2@abc1234567890123456789012345678901234abcd
""")
    la10 = [f for f in result.findings if f.rule == "LA10"]
    assert la10, "Expected LA10 for git deps"
    unpinned = [f for f in la10 if "not pinned" in f.message]
    assert unpinned, "Expected unpinned git dep warning"
    print("  ✅ LA10 — git dependencies detected")


def test_clean_requirements():
    """Clean requirements.txt should pass."""
    result = _scan("requirements.txt", """
requests==2.31.0 --hash=sha256:abcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890
flask==3.0.0 --hash=sha256:1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef
""")
    non_info = [f for f in result.findings if f.severity != "info"]
    assert result.score >= 90, f"Expected high score, got {result.score}"
    print(f"  ✅ Clean requirements.txt → {result.grade} ({result.score}/100)")


def test_clean_pipfile_lock():
    """Clean Pipfile.lock should pass."""
    result = _scan("Pipfile.lock", json.dumps({
        "_meta": {"hash": {"sha256": "abc"}, "pipfile-spec": 6},
        "default": {
            "requests": {
                "version": "==2.31.0",
                "hashes": ["sha256:abcdef1234567890"],
            },
            "flask": {
                "version": "==3.0.0",
                "hashes": ["sha256:1234567890abcdef"],
            },
        },
        "develop": {},
    }))
    assert result.score >= 90, f"Expected high score, got {result.score}"
    print(f"  ✅ Clean Pipfile.lock → {result.grade} ({result.score}/100)")


def test_uv_lock_parse():
    """Test uv.lock parsing."""
    result = _scan("uv.lock", """
version = 1
requires-python = ">=3.9"

[[package]]
name = "requests"
version = "2.31.0"

[[package.wheels]]
url = "https://files.pythonhosted.org/packages/requests-2.31.0-py3-none-any.whl"
hash = "sha256:abcdef1234567890"

[[package]]
name = "flask"
version = "3.0.0"

[[package.wheels]]
url = "https://files.pythonhosted.org/packages/flask-3.0.0-py3-none-any.whl"
hash = "sha256:1234567890abcdef"
""")
    assert result.packages_scanned >= 2, f"Expected ≥2 packages, got {result.packages_scanned}"
    assert result.lockfile_format == "uv"
    print(f"  ✅ uv.lock parsed → {result.packages_scanned} packages, {result.grade}")


def test_poetry_lock_parse():
    """Test poetry.lock parsing."""
    result = _scan("poetry.lock", """
[[package]]
name = "requests"
version = "2.31.0"

[[package]]
name = "flask"
version = "3.0.0"

[metadata]
python-versions = "^3.9"
""")
    assert result.packages_scanned >= 2
    assert result.lockfile_format == "poetry"
    print(f"  ✅ poetry.lock parsed → {result.packages_scanned} packages, {result.grade}")


def test_json_output():
    """JSON output should be valid."""
    result = _scan("requirements.txt", "requests==2.31.0\nflask\n")
    json_str = lockaudit.format_json(result)
    data = json.loads(json_str)
    assert data["tool"] == "lockaudit"
    assert "findings" in data
    assert "packages_scanned" in data
    print("  ✅ JSON output valid")


def test_severity_filter():
    """Severity filter should work."""
    content = """
requests
flask
--extra-index-url https://evil.com/
"""
    result_all = _scan("requirements.txt", content)
    result_high = _scan("requirements.txt", content, severity_filter="high")
    assert len(result_high.findings) <= len(result_all.findings)
    assert all(f.severity in ("critical", "high") for f in result_high.findings)
    print("  ✅ Severity filter works")


def test_ignore_rules():
    """Rule ignore should work."""
    content = "requests\nflask\n"
    result_all = _scan("requirements.txt", content)
    result_filtered = _scan("requirements.txt", content, ignore_rules={"LA01", "LA04"})
    assert not any(f.rule in ("LA01", "LA04") for f in result_filtered.findings)
    print("  ✅ Rule ignore works")


if __name__ == "__main__":
    print("Running lockaudit tests...\n")
    tests = [
        test_la01_missing_hashes_partial,
        test_la01_no_hashes,
        test_la02_mixed_algorithms,
        test_la03_http_sources,
        test_la04_unpinned,
        test_la05_duplicates,
        test_la06_suspicious_sources,
        test_la07_dependency_confusion,
        test_la09_private_names,
        test_la10_git_deps,
        test_clean_requirements,
        test_clean_pipfile_lock,
        test_uv_lock_parse,
        test_poetry_lock_parse,
        test_json_output,
        test_severity_filter,
        test_ignore_rules,
    ]

    passed = failed = 0
    for test in tests:
        try:
            test()
            passed += 1
        except AssertionError as e:
            print(f"  ❌ FAIL — {test.__name__}: {e}")
            failed += 1
        except Exception as e:
            print(f"  ❌ ERROR — {test.__name__}: {type(e).__name__}: {e}")
            failed += 1

    print(f"\n{'═' * 55}")
    print(f"Results: {passed} passed, {failed} failed, {passed + failed} total")
    sys.exit(1 if failed else 0)
