# CyberRadar CVE MCP integration

## Scope
CyberRadar remains the source of truth for NVD, CISA KEV, FIRST EPSS and its existing risk formula. This integration adds read-only OSV.dev package-version queries, explicit-reference MITRE ATT&CK mapping and an MCP stdio interface. No upstream CVE MCP Server implementation source is copied.

## Upstream audit and attribution
Reviewed: https://github.com/mukul975/cve-mcp-server

The upstream repository has inconsistent license metadata: its root LICENSE is Apache License 2.0, while README.md and the MIT classifier in pyproject.toml state MIT. Treat the actual LICENSE file as authoritative unless the maintainer clarifies otherwise. CyberRadar's own root LICENSE is MIT and its README badge must match it. This integration independently implements adapters against public OSV and MITRE data interfaces and reuses CyberRadar's own NVD/KEV/EPSS pipeline. See THIRD_PARTY_NOTICES.md.

## Install and run
Install the repository requirements, then start the stdio server:

    python -m pip install -r requirements.txt
    python -m mcp_server

Configure the optional NVD_API_KEY in your environment if higher NVD rate limits are needed.

## MCP tools
Run python -m mcp_server to expose read-only tools over stdio:
- cyberradar_cve_intelligence(cve_id): NVD + existing KEV/EPSS enrichment and CyberRadar score, with source status and evidence.
- cyberradar_scan_dependency(package, ecosystem, version): OSV.dev package query.
- cyberradar_map_attack(cve_id): ATT&CK Enterprise techniques that explicitly mention the CVE in STIX.
No inbound HTTP listener is opened. Tools do not patch, quarantine, scan hosts, execute code or change dependencies.

## Risk scoring
Version cyberradar-cvss40-epss60-kev100-v1 preserves CyberRadar's formula: CISA KEV membership => 100; otherwise round(4 * CVSS + 60 * EPSS), with missing values treated as zero. Component values and source evidence are returned. This is not the upstream project's scoring formula. Missing sources are marked partial/error, never as a clean bill of health.

## Security and privacy
- Fixed HTTPS hosts only: services.nvd.nist.gov, api.osv.dev and raw.githubusercontent.com.
- Callers provide CVE/package identifiers, never URLs; redirects are disabled.
- Response limits: 5 MiB for API JSON and 60 MiB for the ATT&CK STIX bundle.
- Optional NVD key uses existing NVD_API_KEY configuration and is not returned or logged.
- CVE/package inputs are validated before requests.
- Process-memory cache only: CVE/OSV one hour; ATT&CK mapping/data 24 hours. Restart clears cache.
- Queries disclose CVE IDs or package names/versions to the relevant public provider. Do not submit confidential identifiers unless disclosure is acceptable.

## AttackWatch contract
docs/attackwatch-intelligence-v1.schema.json defines the versioned payload. Consumers must check schema_version, partial and every source status. Preserve score with scoring_version and components; never treat it as a patch command or authorization decision. Contract is read-only and independent of Streamlit.

## Limitations
- ATT&CK mapping reports explicit CVE references only; it does not infer causality or actor attribution.
- OSV coverage depends on ecosystem and package/version metadata.
- MCP stdio only; no authenticated HTTP service.
- No network scanning, exploit execution, remediation, WAF enforcement or automatic quarantine.
- Existing dashboard aggregation remains subject to upstream API availability, rate limits, pagination and cache freshness.
