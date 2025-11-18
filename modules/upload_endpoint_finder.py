"""
Upload Endpoint Finder - PossibleVuln
Discovers file upload endpoints
"""
import aiohttp
import asyncio
import re

SEVERITY = "PossibleVuln"

UPLOAD_PATHS = [
    '/upload',
    '/upload.php',
    '/file/upload',
    '/api/upload',
    '/api/v1/upload',
    '/admin/upload',
    '/user/upload',
    '/profile/upload',
    '/avatar/upload',
    '/media/upload'
]

async def scan_url(url: str) -> bool:
    """Find file upload endpoints"""

    if not url.startswith(('http://', 'https://')):
        url = f"https://{url}"

    base_url = url.rstrip('/')
    timeout = aiohttp.ClientTimeout(total=3)
    found = []

    try:
        connector = aiohttp.TCPConnector(ssl=False, limit=15)
        async with aiohttp.ClientSession(connector=connector, timeout=timeout) as session:
            tasks = []

            for path in UPLOAD_PATHS:
                test_url = f"{base_url}{path}"
                tasks.append(check_upload_endpoint(session, test_url))

            results = await asyncio.gather(*tasks, return_exceptions=True)

            for i, result in enumerate(results):
                if result is True:
                    found.append(UPLOAD_PATHS[i])

    except Exception:
        pass

    if found:
        print(f"[UPLOAD] Upload endpoints found on {url}: {', '.join(found)}")
        return True

    return False


async def check_upload_endpoint(session: aiohttp.ClientSession, url: str) -> bool:
    """Check if upload endpoint exists"""
    try:
        async with session.get(url, allow_redirects=False) as resp:
            # Upload endpoints typically return 200, 401, 403, or 405 (not 404)
            if resp.status in [200, 401, 403, 405]:
                return True
    except Exception:
        pass
    return False
