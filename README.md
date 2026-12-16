# CyberRadar

**Defensive vulnerability intelligence and risk prioritisation.**

CyberRadar combines recent CVEs from NVD with the CISA Known Exploited Vulnerabilities catalogue and FIRST EPSS exploitation-probability scores. The Streamlit dashboard is an analyst-facing research tool; it is not an endpoint security product and does not apply patches, WAF rules, or network controls.

## Features

- **NVD vulnerability feed:** publication-date query with a selectable 7-, 30-, 90-, or 120-day window.
- **CISA KEV matching:** identifies CVEs present in the Known Exploited Vulnerabilities catalogue.
- **FIRST EPSS enrichment:** attaches exploitation-probability scores where the feed returns a value.
- **Composite risk score:** combines CVSS (40%) and EPSS (60%); KEV-listed entries receive a priority score of 100.
- **Coverage-aware scoring:** records missing a required CVSS or EPSS input remain unscored instead of receiving an artificially low composite.
- **Analyst dashboard:** severity radar, vendor summary, risk posture gauge, filters, and CSV export.
- **Source-completeness handling:** NVD pagination, CISA KEV, and EPSS transport/schema failures are surfaced. Incomplete source snapshots are not displayed as complete results.

## Data integrity and interpretation

NVD queries are limited to a maximum 120-day publication window. The dashboard shows the successful retrieval timestamp and selected NVD time window.

If an NVD page fails after earlier pages succeeded, the partial NVD records are discarded and the dashboard reports an incomplete scan. A failed CISA KEV request is not treated as an empty KEV catalogue. A failed EPSS request also stops the snapshot rather than silently replacing unavailable probabilities with zero.

An individual CVE may still have no EPSS result even when the EPSS service responds successfully. Such a CVE is shown without a composite risk score and excluded from the posture average. KEV-listed CVEs receive the configured priority score of 100.

**Important:** absence from these feeds does not establish that a product, network, or organisation is safe. The dashboard is a research and prioritisation aid, not a complete threat feed or automatic defence system.

## Solidifier label

The dashboard's KEV marker is an analyst-prioritisation indicator only. It records CVEs for review in the Streamlit session. It does not quarantine vulnerabilities, deploy WAF rules, change endpoint state, or remediate a system.

## Quick Start

```bash
git clone https://github.com/Gitcoder12/CyberRadar.git
cd CyberRadar
python -m pip install -r requirements.txt
streamlit run dashboard.py
```

Set `NVD_API_KEY` in the environment to use the authenticated NVD request rate.

## Tests

```bash
python -m unittest discover -s tests -v
```

The GitHub Actions workflow runs source compilation and the threat-feed regression tests on pushes and pull requests targeting `main` or `unified`.

## License

MIT

---

## AI-maintained project notes (secondary — 2026-11-13)

This section supplements the maintainer-authored README above. The original text has been restored verbatim from Git-history baseline `5cac0633648d3f716f9f0e44c6a4bf8cb2e1ee41`; this addendum does not replace or certify the original claims.

- The source tree, runtime data and tests are the implementation source of truth. Roadmap items, draft PRs and AI-generated descriptions are not shipped features by themselves.
- Preserve existing maintainer-provided data. Never replace real data with synthetic or placeholder records. Clearly label and isolate test fixtures.
- Mark unverified sources, IDs, records, metrics and external claims as unknown/unverified instead of guessing.
- Verify setup, execution, test commands and public claims against the exact current commit before using this project in a job, research or academic application.
- See [MODEL_AUDIT_ROUTER.md](MODEL_AUDIT_ROUTER.md) for the independent model review and merge gate.

---

## Engineering Audit & Handover — 2026-11-17

**Reviewed commit:** `4505dd9bf3a91c14ce6c00639e5b8538c3d621a2` (`main`). Static inspection covered `app.py` and `fetcher.py`; runtime tests were not executed.

### Confirmed findings
- The dashboard retrieves data from external threat-intelligence sources (including CISA KEV, URLhaus, and Ransomware.live) and applies cache windows. Displayed data is therefore dependent on upstream availability, source schemas, and cache freshness.
- The fetcher stops NVD pagination after an exception and returns whatever has already been collected; consumers need to distinguish partial results from a complete query.
- The dashboard's error paths return DataFrames containing an `Error` column. Downstream display/analysis code must handle these error-shaped results rather than assuming normal vulnerability columns.
- The reviewed code does not establish that every listed event is independently validated or that the dashboard is a complete threat-intelligence feed.

### Next actions
1. Surface source, retrieval timestamp, cache age, partial-result status, and upstream errors in the UI.
2. Add schema-drift and partial-pagination tests for each external feed.
3. Keep threat data as defensive intelligence; avoid implying that absence from these feeds means a system is safe.

**Verification status:** static source inspection only; live APIs, dashboard behavior, and tests remain unverified.

---

## Examples Used
- Prioritizing a CVE listed in CISA KEV
- Comparing CVSS severity with EPSS exploitation likelihood
- Reviewing vulnerability exposure across vendors and time windows

---

## Repository navigation

[Alphabetical file index](FILE_INDEX.md)
