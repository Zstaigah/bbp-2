"""
SSRF Parameter Finder - ActiveVuln
Detects potential SSRF-vulnerable parameters in URLs
"""
import aiohttp
import asyncio
from urllib.parse import urlparse, parse_qs, urlencode, urlunparse

SEVERITY = "ActiveVuln"

async def scan_url(url: str) -> bool:
    """Scan URL for potential SSRF parameters"""

    parsed = urlparse(url)
    params = parse_qs(parsed.query)

    if not params:
        return False

    # Common SSRF parameter names
    ssrf_indicators = [
        'url', 'uri', 'path', 'dest', 'redirect', 'return', 'returnTo',
        'goto', 'target', 'link', 'next', 'callback', 'rurl', 'file',
        'load', 'fetch', 'proxy', 'webhook', 'api', 'endpoint'
    ]

    found_suspicious = []

    for param_name in params.keys():
        param_lower = param_name.lower()

        # Check if parameter name indicates URL/redirect capability
        if any(indicator in param_lower for indicator in ssrf_indicators):
            found_suspicious.append(param_name)

    if found_suspicious:
        print(f"[SSRF] Potential SSRF parameters in {url}: {', '.join(found_suspicious)}")
        return True

    return False
