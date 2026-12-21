import json

import pytest

from app.demo.loader import FILES_DIR
from app.ingest.enrich import cvss3_score, summarize_osv
from app.ingest.parsers import ParseError, canonical_id, clean_ids, detect, make_purl, parse_scan
from app.ingest.runtime import match_patterns, path_matches

BANCO = FILES_DIR / "banco-austral"
LAB = FILES_DIR / "laboratorio-owasp"


def test_detect_all_demo_formats():
    assert detect((BANCO / "export-trivy.json").read_text()) == "trivy"
    assert detect((BANCO / "export-snyk.json").read_text()) == "snyk"
    assert detect((BANCO / "export-dependabot.json").read_text()) == "dependabot"
    assert detect((LAB / "npm-audit-juiceshop.json").read_text()) == "npm-audit"
    assert detect((LAB / "pip-audit-pygoat.json").read_text()) == "pip-audit"
    assert detect((BANCO / "ebpf-tetragon.jsonl").read_text()) == "tetragon"


def test_detect_rejects_lockfile_and_garbage():
    with pytest.raises(ParseError, match="package-lock"):
        detect((LAB / "juiceshop-package-lock.json").read_text())
    with pytest.raises(ParseError):
        detect('{"hola": 1}')
    with pytest.raises(ParseError, match="JSON"):
        detect("esto no es json")


def test_trivy_fields():
    alerts = parse_scan("trivy", (BANCO / "export-trivy.json").read_text())
    log4j = next(a for a in alerts if a.name == "log4j-core" and a.app_hint == "pagos-api")
    assert log4j.ids == ["CVE-2021-44228"] and log4j.severity == "critical" and log4j.cvss == 10.0
    assert log4j.path == "/app/lib/log4j-core-2.14.1.jar" and log4j.ecosystem == "maven"


def test_npm_audit_versions_from_lockfile():
    text = (LAB / "npm-audit-juiceshop.json").read_text()
    lock = (LAB / "juiceshop-package-lock.json").read_text()
    with_lock = parse_scan("npm-audit", text, lock)
    without = parse_scan("npm-audit", text)
    assert len(with_lock) == 55
    assert all(a.version for a in with_lock)
    assert not any(a.version for a in without)
    assert all(a.ids[0].startswith("GHSA-") for a in with_lock)


def test_pip_audit_ids_and_dedup():
    alerts = parse_scan("pip-audit", (LAB / "pip-audit-pygoat.json").read_text())
    black = [a for a in alerts if a.name == "black"]
    assert len({a.source_id for a in black}) == len(black)
    assert any(i.startswith("CVE-") for i in black[0].ids)


def test_dependabot_version_guess():
    alerts = parse_scan("dependabot", (BANCO / "export-dependabot.json").read_text())
    assert alerts[0].version == "" and alerts[0].extra["version_guess"] == "2.14.1"


def test_ids_and_purl():
    ids = clean_ids("ghsa-AbCd-2345-wxyz", ["cve-2021-44228", "CVE-2021-44228"])
    assert ids == ["GHSA-abcd-2345-wxyz", "CVE-2021-44228"]
    assert canonical_id(ids) == "CVE-2021-44228"
    assert make_purl("npm", "@cyclonedx/cyclonedx-npm", "4.2.1") == "pkg:npm/%40cyclonedx/cyclonedx-npm@4.2.1"
    assert make_purl("pypi", "Django_Allauth", "0.52.0") == "pkg:pypi/django-allauth@0.52.0"
    assert make_purl("maven", "org.apache.logging.log4j:log4j-core", "2.14.1") == \
        "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"
    assert make_purl("deb", "libssl3", "3.0.5-4") == "pkg:deb/debian/libssl3@3.0.5-4"


def test_runtime_patterns():
    sp = "/usr/local/lib/python3.11/site-packages"
    assert path_matches(f"{sp}/yaml/__init__.py", match_patterns("pypi", "PyYAML", "5.1", []))
    assert path_matches(f"{sp}/allauth/__init__.py", match_patterns("pypi", "django-allauth", "0.52", []))
    assert not path_matches(f"{sp}/django/__init__.py", match_patterns("pypi", "django-allauth", "0.52", []))
    assert path_matches("/app/node_modules/a/node_modules/lodash/lodash.js", match_patterns("npm", "lodash", "4", []))
    assert path_matches("/usr/lib/x86_64-linux-gnu/libssl.so.3", match_patterns("deb", "libssl3", "3.0.5", []))
    assert path_matches("/app/lib/log4j-core-2.14.1.jar", match_patterns("maven", "log4j-core", "2.14.1", []))
    assert not path_matches("/app/lib/log4j-core-2.17.1.jar", match_patterns("maven", "log4j-core", "2.14.1", []))


def test_cvss3_calculator():
    assert cvss3_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H") == 10.0
    assert cvss3_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H") == 9.8
    assert cvss3_score("CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:N/A:H") == 5.9
    assert cvss3_score("basura") is None


def test_summarize_osv():
    rec = {"id": "GHSA-x", "aliases": ["CVE-1"], "summary": "s",
           "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
           "database_specific": {"severity": "MODERATE"}}
    out = summarize_osv(rec)
    assert out["severity"] == "medium" and out["cvss"] == 9.8


def test_demo_logs_are_valid_jsonl():
    for path in (BANCO / "ebpf-tetragon.jsonl", LAB / "ebpf-tetragon.jsonl"):
        lines = path.read_text().splitlines()
        assert len(lines) > 500
        assert all(json.loads(line)["time"] for line in lines[:200])


def test_snyk_vendor_id_only_without_cve():
    alerts = parse_scan("snyk", (BANCO / "export-snyk.json").read_text())
    log4j = next(a for a in alerts if a.name == "log4j-core")
    assert log4j.ids == ["CVE-2021-44228"] and log4j.source_id.startswith("SNYK-")
