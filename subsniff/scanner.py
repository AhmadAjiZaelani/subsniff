"""
SubSniff - Passive Subdomain Scanner
Ethical passive-only subdomain enumeration from public sources.
"""

import asyncio
import aiohttp
import json
import sys
import time
from typing import Set, List, Optional
from urllib.parse import quote


# === Source Functions ===
# Each returns a list of subdomains found. All passive, no active probing.

async def source_crtsh(session: aiohttp.ClientSession, domain: str) -> List[str]:
    """crt.sh - Certificate Transparency logs"""
    url = f"https://crt.sh/?q=%25.{domain}&output=json"
    try:
        async with session.get(url, timeout=aiohttp.ClientTimeout(total=15)) as resp:
            if resp.status != 200:
                return []
            data = await resp.json()
            subs = set()
            for entry in data:
                name = entry.get("name_value", "")
                for line in name.split("\n"):
                    line = line.strip().lower()
                    if line.endswith(f".{domain}") or line == domain:
                        if "*" not in line:
                            subs.add(line)
            return list(subs)
    except Exception:
        return []


async def source_hackertarget(session: aiohttp.ClientSession, domain: str) -> List[str]:
    """HackerTarget API"""
    url = f"https://api.hackertarget.com/hostsearch/?q={domain}"
    try:
        async with session.get(url, timeout=aiohttp.ClientTimeout(total=10)) as resp:
            if resp.status != 200:
                return []
            text = await resp.text()
            subs = set()
            for line in text.strip().split("\n"):
                if "," in line:
                    host = line.split(",")[0].strip().lower()
                    if host.endswith(f".{domain}") or host == domain:
                        subs.add(host)
            return list(subs)
    except Exception:
        return []


async def source_alienvault(session: aiohttp.ClientSession, domain: str) -> List[str]:
    """AlienVault OTX"""
    url = f"https://otx.alienvault.com/api/v1/indicators/domain/{domain}/passive_dns"
    try:
        async with session.get(url, timeout=aiohttp.ClientTimeout(total=10)) as resp:
            if resp.status != 200:
                return []
            data = await resp.json()
            subs = set()
            for entry in data.get("passive_dns", []):
                host = entry.get("hostname", "").strip().lower()
                if host.endswith(f".{domain}") or host == domain:
                    if "*" not in host:
                        subs.add(host)
            return list(subs)
    except Exception:
        return []


async def source_certspotter(session: aiohttp.ClientSession, domain: str) -> List[str]:
    """CertSpotter API (free, no key needed)"""
    url = f"https://api.certspotter.com/v1/issuances?domain={domain}&include_subdomains=true&expand=dns_names"
    try:
        async with session.get(url, timeout=aiohttp.ClientTimeout(total=10)) as resp:
            if resp.status != 200:
                return []
            data = await resp.json()
            subs = set()
            for entry in data:
                for name in entry.get("dns_names", []):
                    name = name.strip().lower()
                    if name.endswith(f".{domain}") or name == domain:
                        if "*" not in name:
                            subs.add(name)
            return list(subs)
    except Exception:
        return []


async def source_anubis(session: aiohttp.ClientSession, domain: str) -> List[str]:
    """Anubis-DB"""
    url = f"https://jldc.me/anubis/subdomains/{domain}"
    try:
        async with session.get(url, timeout=aiohttp.ClientTimeout(total=10)) as resp:
            if resp.status != 200:
                return []
            data = await resp.json()
            subs = set()
            for name in data:
                if isinstance(name, str):
                    name = name.strip().lower()
                    if name.endswith(f".{domain}") or name == domain:
                        if "*" not in name:
                            subs.add(name)
            return list(subs)
    except Exception:
        return []


async def source_rapiddns(session: aiohttp.ClientSession, domain: str) -> List[str]:
    """RapidDNS"""
    url = f"https://rapiddns.io/subdomain/{domain}?full=1"
    try:
        async with session.get(url, timeout=aiohttp.ClientTimeout(total=10)) as resp:
            if resp.status != 200:
                return []
            text = await resp.text()
            subs = set()
            # Parse from HTML - subdomains appear in table rows
            import re
            matches = re.findall(r'<td>([\w.-]+\.' + re.escape(domain) + r')</td>', text)
            for m in matches:
                m = m.strip().lower()
                if "*" not in m:
                    subs.add(m)
            return list(subs)
    except Exception:
        return []


# === Source Registry ===

SOURCES = {
    "crt.sh": source_crtsh,
    "hackertarget": source_hackertarget,
    "alienvault": source_alienvault,
    "certspotter": source_certspotter,
    "anubis": source_anubis,
    "rapiddns": source_rapiddns,
}


# === Scanner Engine ===

async def scan_domain(
    domain: str,
    sources: Optional[List[str]] = None,
    verbose: bool = False,
) -> dict:
    """
    Run passive subdomain enumeration against a domain.
    Returns dict with 'subdomains' set and 'stats' dict.
    """
    if sources is None:
        sources = list(SOURCES.keys())

    all_subs: Set[str] = set()
    source_stats = {}
    domain = domain.lower().strip()
    if domain.startswith("http://") or domain.startswith("https://"):
        domain = domain.split("://", 1)[1]
    domain = domain.rstrip("/")

    connector = aiohttp.TCPConnector(limit=10)
    async with aiohttp.ClientSession(connector=connector) as session:
        tasks = []
        task_names = []

        for src_name in sources:
            if src_name not in SOURCES:
                continue
            tasks.append(SOURCES[src_name](session, domain))
            task_names.append(src_name)

        results = await asyncio.gather(*tasks, return_exceptions=True)

        for name, result in zip(task_names, results):
            if isinstance(result, Exception):
                source_stats[name] = {"status": "error", "count": 0}
            else:
                count = len(result)
                all_subs.update(result)
                source_stats[name] = {"status": "ok", "count": count}

    return {
        "domain": domain,
        "subdomains": sorted(all_subs),
        "total": len(all_subs),
        "stats": source_stats,
    }


def scan(domain: str, sources: Optional[List[str]] = None, verbose: bool = False) -> dict:
    """Sync wrapper for scan_domain."""
    return asyncio.run(scan_domain(domain, sources, verbose))
