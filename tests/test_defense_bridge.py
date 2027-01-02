"""Tests for CyberRadar headless defense_envelope/v1 bridge."""

from __future__ import annotations

import json
from pathlib import Path

from defense_bridge import (
    ENVELOPE_SCHEMA,
    build_cyberradar_envelope,
    compute_envelope_digest,
    extract_manifest_packages,
    main,
)
from models import Vulnerability


def test_extract_manifest_packages_across_ecosystems(tmp_path: Path) -> None:
    (tmp_path / "requirements.txt").write_text(
        "requests>=2.31.0\n# comment\nPyYAML==6.0\n", encoding="utf-8"
    )
    (tmp_path / "Cargo.toml").write_text('[dependencies]\nserde = "1.0"\n', encoding="utf-8")
    (tmp_path / "package.json").write_text(
        '{"dependencies": {"express": "^4.19.0"}}', encoding="utf-8"
    )

    pkgs = extract_manifest_packages(tmp_path)
    assert pkgs == ["express", "pyyaml", "requests", "serde"]


def test_build_cyberradar_envelope_matches_packages_and_seals_sha256() -> None:
    vulns = [
        Vulnerability(
            cve_id="CVE-2026-9001",
            description="Critical vulnerability in requests HTTP header parsing.",
            severity="CRITICAL",
            cvss_score=9.8,
            epss_score=0.91,
            is_kev=True,
            vendor="Requests",
            composite_risk=96,
        ),
        Vulnerability(
            cve_id="CVE-2026-9002",
            description="Unrelated kernel printer driver bug.",
            severity="LOW",
            cvss_score=2.5,
            is_kev=False,
            vendor="OtherVendor",
            composite_risk=15,
        ),
    ]
    envelope = build_cyberradar_envelope(
        vulns, packages=["requests"], source_mode="offline_snapshot"
    )

    assert envelope["schema"] == ENVELOPE_SCHEMA
    assert envelope["source"] == "cyberradar"
    assert envelope["status"] == "alert"
    assert envelope["metrics"]["kev_hits"] == 1
    assert envelope["metrics"]["matched_cves"] == 1
    assert envelope["findings"][0]["cve"] == "CVE-2026-9001"
    assert envelope["sha256"] == compute_envelope_digest(envelope)


def test_cli_offline_snapshot_writes_verified_envelope(tmp_path: Path) -> None:
    repo = tmp_path / "sample_repo"
    repo.mkdir()
    (repo / "requirements.txt").write_text(
        "openssl-python>=1.0\nfastapi>=0.110\n", encoding="utf-8"
    )

    cve_file = tmp_path / "cves.json"
    cve_file.write_text(
        json.dumps(
            [
                {
                    "cve_id": "CVE-2026-7777",
                    "description": "FastAPI middleware bypass",
                    "severity": "HIGH",
                    "cvss_score": 8.1,
                    "is_kev": False,
                    "vendor": "FastAPI",
                    "composite_risk": 75,
                }
            ]
        ),
        encoding="utf-8",
    )
    out_file = tmp_path / "cyberradar-envelope.json"

    exit_code = main(["--target", str(repo), "--cve-file", str(cve_file), "--out", str(out_file)])
    assert exit_code == 0

    payload = json.loads(out_file.read_text(encoding="utf-8"))
    assert payload["schema"] == ENVELOPE_SCHEMA
    assert payload["findings"][0]["cve"] == "CVE-2026-7777"
    assert payload["sha256"] == compute_envelope_digest(payload)
