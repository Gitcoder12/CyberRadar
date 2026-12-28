"""Read-only Model Context Protocol interface for CyberRadar intelligence."""
from __future__ import annotations

import asyncio

from mcp.server.fastmcp import FastMCP  # type: ignore[attr-defined]

from cyberradar_intel import get_cve_intelligence, map_cve_to_attack, scan_dependency

mcp = FastMCP("CyberRadar")

@mcp.tool()
async def cyberradar_cve_intelligence(cve_id: str) -> dict:
    """Get NVD, CISA KEV, FIRST EPSS and evidence-backed CyberRadar risk for a CVE."""
    return await asyncio.to_thread(get_cve_intelligence, cve_id)

@mcp.tool()
async def cyberradar_scan_dependency(package: str, ecosystem: str, version: str = "") -> dict:
    """Query OSV.dev for known vulnerabilities affecting a package version."""
    return await asyncio.to_thread(scan_dependency, package, ecosystem, version)

@mcp.tool()
async def cyberradar_map_attack(cve_id: str) -> dict:
    """Find explicit MITRE ATT&CK Enterprise technique references for a CVE."""
    return await asyncio.to_thread(map_cve_to_attack, cve_id)

def main() -> None:
    """Run MCP over stdio; no inbound network listener is opened."""
    mcp.run()

if __name__ == "__main__":
    main()
