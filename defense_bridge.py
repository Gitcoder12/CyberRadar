"""Headless CLI and `defense_envelope/v1` exporter for CyberRadar.

Matches repository dependency manifests (requirements.txt, pyproject.toml,
Cargo.toml, package.json) against live or offline NVD/CISA KEV/EPSS CVE feeds
and emits a SHA-256 tamper-evident `defense_envelope/v1` JSON document for the
Gitcoder12 5-Layer Defense Stack.
"""

from __future__ import annotations

import argparse
import datetime
import hashlib
import json
import re
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from fetcher import get_enriched_cves
from models import Vulnerability

ENVELOPE_SCHEMA = "defense_envelope/v1"


def compute_envelope_digest(payload: dict[str, Any]) -> str:
    """Return canonical SHA-256 digest of a defense envelope without `sha256`."""
    body = {key: value for key, value in payload.items() if key != "sha256"}
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def extract_manifest_packages(target: Path) -> list[str]:
    """Extract normalized dependency names from a repo directory or manifest file."""
    files: list[Path]
    if target.is_file():
        files = [target]
    elif target.is_dir():
        files = [
            candidate
            for name in ("requirements.txt", "pyproject.toml", "Cargo.toml", "package.json")
            if (candidate := target / name).is_file()
        ]
    else:
        return []

    packages: set[str] = set()
    for manifest in files:
        name = manifest.name.lower()
        text = manifest.read_text(encoding="utf-8", errors="ignore")
        if name == "requirements.txt":
            for raw_line in text.splitlines():
                cleaned = raw_line.split("#", 1)[0].strip()
                if not cleaned or cleaned.startswith("-"):
                    continue
                match = re.match(r"^([A-Za-z0-9_.\-]+)", cleaned)
                if match:
                    packages.add(match.group(1).lower())
        elif name == "pyproject.toml":
            in_deps = False
            for line in text.splitlines():
                stripped = line.strip()
                if stripped.startswith("dependencies") and "[" in stripped:
                    in_deps = True
                if in_deps:
                    for token in re.findall(r'["\']([A-Za-z0-9_.\-]+)', stripped):
                        packages.add(token.lower())
                    if "]" in stripped:
                        in_deps = False
        elif name == "cargo.toml":
            section = ""
            for line in text.splitlines():
                stripped = line.strip()
                if stripped.startswith("["):
                    section = stripped.lower()
                    continue
                if "dependencies" in section and "=" in stripped and not stripped.startswith("#"):
                    dep = stripped.split("=", 1)[0].strip().strip('"').strip("'")
                    if re.match(r"^[A-Za-z0-9_\-]+$", dep):
                        packages.add(dep.lower())
        elif name == "package.json":
            try:
                parsed = json.loads(text)
            except ValueError:
                continue
            if isinstance(parsed, dict):
                for section_key in ("dependencies", "devDependencies"):
                    section_map = parsed.get(section_key)
                    if isinstance(section_map, dict):
                        for pkg in section_map:
                            packages.add(str(pkg).lower())
    return sorted(packages)


def match_vulnerabilities(
    vulnerabilities: Sequence[Vulnerability],
    packages: Sequence[str],
) -> list[dict[str, Any]]:
    """Correlate CVEs against package/vendor names using token-boundary matching."""
    normalized_pkgs = [pkg.lower().strip() for pkg in packages if pkg.strip()]
    findings: list[dict[str, Any]] = []
    for vuln in vulnerabilities:
        haystack = f"{vuln.vendor} {vuln.description}".lower()
        matched = [
            pkg
            for pkg in normalized_pkgs
            if re.search(rf"(?<![a-z0-9_\-]){re.escape(pkg)}(?![a-z0-9_\-])", haystack)
        ]
        if normalized_pkgs and not matched:
            continue
        findings.append(
            {
                "cve": vuln.cve_id,
                "severity": vuln.severity.lower(),
                "cvss_score": vuln.cvss_score,
                "epss_score": vuln.epss_score,
                "is_kev": vuln.is_kev,
                "vendor": vuln.vendor,
                "composite_risk": vuln.composite_risk,
                "matched_packages": matched,
                "message": vuln.description[:240],
            }
        )
    findings.sort(key=lambda item: (item["is_kev"], item["composite_risk"]), reverse=True)
    return findings


def build_cyberradar_envelope(
    vulnerabilities: Sequence[Vulnerability],
    *,
    packages: Sequence[str] = (),
    source_mode: str = "live",
    generated_at: str | None = None,
) -> dict[str, Any]:
    """Build a SHA-256 sealed `defense_envelope/v1` report from enriched CVEs."""
    findings = match_vulnerabilities(vulnerabilities, packages)
    kev_hits = sum(1 for item in findings if item["is_kev"])
    critical_hits = sum(1 for item in findings if item["severity"] == "critical")
    high_hits = sum(1 for item in findings if item["severity"] == "high")

    penalty = min(100, kev_hits * 25 + critical_hits * 18 + high_hits * 10 + len(findings) * 3)
    score = max(0, 100 - penalty)
    status = "alert" if findings else "ok"

    timestamp = generated_at or datetime.datetime.now(datetime.UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    envelope: dict[str, Any] = {
        "schema": ENVELOPE_SCHEMA,
        "source": "cyberradar",
        "generated_at": timestamp,
        "status": status,
        "score": score,
        "findings": findings,
        "metrics": {
            "source_mode": source_mode,
            "cves_evaluated": len(vulnerabilities),
            "packages_scanned": len(packages),
            "matched_cves": len(findings),
            "kev_hits": kev_hits,
            "critical_hits": critical_hits,
        },
    }
    envelope["sha256"] = compute_envelope_digest(envelope)
    return envelope


def load_offline_vulnerabilities(path: Path) -> list[Vulnerability]:
    """Load Vulnerability objects from an offline JSON file (list or `vulnerabilities` key)."""
    raw = json.loads(path.read_text(encoding="utf-8"))
    records = raw.get("vulnerabilities", []) if isinstance(raw, dict) else raw
    if not isinstance(records, list):
        raise ValueError("Offline CVE file must contain a JSON array or 'vulnerabilities' list.")
    return [Vulnerability.model_validate(item) for item in records]


def build_parser() -> argparse.ArgumentParser:
    """Build CLI argument parser for CyberRadar defense stack export."""
    parser = argparse.ArgumentParser(
        description="CyberRadar headless CVE intelligence & defense_envelope/v1 exporter."
    )
    parser.add_argument(
        "--target",
        type=Path,
        help="Optional target repo directory or manifest file to correlate dependencies against.",
    )
    parser.add_argument(
        "--cve-file",
        type=Path,
        help="Optional offline JSON CVE snapshot (skips live network fetch).",
    )
    parser.add_argument(
        "--days",
        type=int,
        default=3,
        help="Lookback window in days for live NVD fetch (default: 3).",
    )
    parser.add_argument(
        "--out",
        type=Path,
        help="Optional output path to write the defense_envelope/v1 JSON.",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entry point."""
    args = build_parser().parse_args(argv)
    packages = extract_manifest_packages(args.target) if args.target else []
    try:
        if args.cve_file:
            vulnerabilities = load_offline_vulnerabilities(args.cve_file)
            mode = "offline_snapshot"
        else:
            vulnerabilities = get_enriched_cves(days_back=max(1, args.days))
            mode = "live_nvd_kev_epss"
    except (OSError, ValueError) as exc:
        print(f"cyberradar-bridge: {exc}", file=sys.stderr)
        return 2

    envelope = build_cyberradar_envelope(vulnerabilities, packages=packages, source_mode=mode)
    rendered = json.dumps(envelope, indent=2, ensure_ascii=False)
    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(rendered + "\n", encoding="utf-8")
    else:
        print(rendered)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
