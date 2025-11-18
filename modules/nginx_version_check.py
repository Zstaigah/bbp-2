"""
NGINX Version Checker - PossibleVuln
Detects NGINX version from Server header
"""
import aiohttp
import asyncio

SEVERITY = "PossibleVuln"

async def scan_url(url: str) -> bool:
    """Check NGINX version from headers"""

    if not url.startswith(('http://', 'https://')):
        url = f"https://{url}"

    timeout = aiohttp.ClientTimeout(total=3)

    try:
        connector = aiohttp.TCPConnector(ssl=False)
        async with aiohttp.ClientSession(connector=connector, timeout=timeout) as session:
            async with session.get(url, allow_redirects=False) as resp:
                server_header = resp.headers.get('Server', '')

                if 'nginx' in server_header.lower():
                    print(f"[NGINX] Server header on {url}: {server_header}")
                    return True

    except Exception:
        pass

    return False
