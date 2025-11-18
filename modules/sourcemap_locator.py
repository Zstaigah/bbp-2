"""
Source Map Locator - Info
Finds JavaScript source map files
"""
import aiohttp
import asyncio
import re

SEVERITY = "Info"

async def scan_url(url: str) -> bool:
    """Locate JavaScript source maps"""

    if not url.startswith(('http://', 'https://')):
        url = f"https://{url}"

    timeout = aiohttp.ClientTimeout(total=3)
    found = []

    try:
        connector = aiohttp.TCPConnector(ssl=False)
        async with aiohttp.ClientSession(connector=connector, timeout=timeout) as session:

            # Fetch main page
            async with session.get(url, allow_redirects=True) as resp:
                if resp.status != 200:
                    return False

                content = await resp.text()

                # Find JS files
                js_files = re.findall(r'<script[^>]+src=["\']([^"\']+\.js)["\']', content)

                if not js_files:
                    return False

                # Check first few JS files for source map references
                base_url = url.rstrip('/')

                for js_file in js_files[:5]:  # Limit to first 5 to stay fast
                    if not js_file.startswith('http'):
                        if js_file.startswith('/'):
                            js_url = f"{base_url}{js_file}"
                        else:
                            js_url = f"{base_url}/{js_file}"
                    else:
                        js_url = js_file

                    try:
                        async with session.get(js_url, allow_redirects=False) as js_resp:
                            if js_resp.status == 200:
                                js_content = await js_resp.text()

                                # Look for sourceMappingURL
                                if '//# sourceMappingURL=' in js_content:
                                    found.append(js_file)
                    except Exception:
                        continue

    except Exception:
        pass

    if found:
        print(f"[SOURCEMAP] Source maps found on {url}: {len(found)} files")
        return True

    return False
