"""
Subdomain Takeover Indicator Scanner - ActiveVuln
Detects potential subdomain takeover indicators
"""
import aiohttp
import asyncio

SEVERITY = "ActiveVuln"

# Common takeover indicators
TAKEOVER_SIGNATURES = [
    "There is no app configured at that hostname",
    "NoSuchBucket",
    "No such app",
    "is not a registered InCloud YouTrack",
    "Repository not found",
    "Unrecognized domain",
    "project not found",
    "Your connection is not private",
    "This domain is not configured",
    "The page you are looking for cannot be found",
    "Fastly error: unknown domain",
    "The requested URL was not found on this server",
    "Not a registered domain",
    "ERROR: The requested URL could not be retrieved"
]

async def scan_domain(domain: str) -> bool:
    """Check domain for takeover indicators"""

    if not domain.startswith(('http://', 'https://')):
        url = f"https://{domain}"
    else:
        url = domain

    timeout = aiohttp.ClientTimeout(total=3)

    try:
        connector = aiohttp.TCPConnector(ssl=False)
        async with aiohttp.ClientSession(connector=connector, timeout=timeout) as session:
            async with session.get(url, allow_redirects=True) as resp:
                content = await resp.text()

                for signature in TAKEOVER_SIGNATURES:
                    if signature.lower() in content.lower():
                        print(f"[TAKEOVER] Potential takeover on {domain}: '{signature}'")
                        return True

    except aiohttp.ClientConnectorError:
        # DNS not resolving could also indicate takeover
        print(f"[TAKEOVER] DNS resolution failed for {domain} - potential takeover")
        return True
    except Exception:
        pass

    return False
