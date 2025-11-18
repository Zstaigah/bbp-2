"""
WordPress Version Checker - PossibleVuln
Detects WordPress installation and version
"""
import aiohttp
import asyncio
import re

SEVERITY = "PossibleVuln"

async def scan_url(url: str) -> bool:
    """Check for WordPress and extract version"""

    if not url.startswith(('http://', 'https://')):
        url = f"https://{url}"

    base_url = url.rstrip('/')
    timeout = aiohttp.ClientTimeout(total=3)

    try:
        connector = aiohttp.TCPConnector(ssl=False)
        async with aiohttp.ClientSession(connector=connector, timeout=timeout) as session:
            # Check readme.html for version
            async with session.get(f"{base_url}/readme.html", allow_redirects=False) as resp:
                if resp.status == 200:
                    content = await resp.text()
                    version_match = re.search(r'Version (\d+\.\d+(?:\.\d+)?)', content)
                    if version_match:
                        version = version_match.group(1)
                        print(f"[WP] WordPress {version} detected on {url}")
                        return True

            # Check meta generator tag
            async with session.get(base_url, allow_redirects=True) as resp:
                if resp.status == 200:
                    content = await resp.text()
                    if 'wp-content' in content or 'wordpress' in content.lower():
                        version_match = re.search(r'WordPress (\d+\.\d+(?:\.\d+)?)', content)
                        if version_match:
                            version = version_match.group(1)
                            print(f"[WP] WordPress {version} detected on {url}")
                            return True
                        else:
                            print(f"[WP] WordPress detected on {url} (version unknown)")
                            return True

    except Exception:
        pass

    return False
