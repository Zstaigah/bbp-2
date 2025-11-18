"""
Accessibility Structure Scanner - Info
Analyzes page structure via headings and landmarks
"""
import aiohttp
import asyncio
import re

SEVERITY = "Info"

async def scan_url(url: str) -> bool:
    """Scan page structure for interesting patterns"""

    if not url.startswith(('http://', 'https://')):
        url = f"https://{url}"

    timeout = aiohttp.ClientTimeout(total=3)

    try:
        connector = aiohttp.TCPConnector(ssl=False)
        async with aiohttp.ClientSession(connector=connector, timeout=timeout) as session:
            async with session.get(url, allow_redirects=True) as resp:
                if resp.status != 200:
                    return False

                content = await resp.text()

                # Count headings
                headings = re.findall(r'<h[1-6][^>]*>(.+?)</h[1-6]>', content, re.IGNORECASE | re.DOTALL)

                # Count forms
                forms = re.findall(r'<form', content, re.IGNORECASE)

                # Count input fields
                inputs = re.findall(r'<input', content, re.IGNORECASE)

                if headings or forms or inputs:
                    print(f"[STRUCTURE] Page structure on {url}: {len(headings)} headings, {len(forms)} forms, {len(inputs)} inputs")
                    return True

    except Exception:
        pass

    return False
