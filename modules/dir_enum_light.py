"""
Light Directory Enumeration - Info
Fast check for common directories
"""
import aiohttp
import asyncio

SEVERITY = "Info"

COMMON_DIRS = [
    '/admin',
    '/api',
    '/backup',
    '/config',
    '/dashboard',
    '/dev',
    '/docs',
    '/login',
    '/panel',
    '/test',
    '/staging',
    '/beta'
]

async def scan_url(url: str) -> bool:
    """Light directory enumeration"""

    if not url.startswith(('http://', 'https://')):
        url = f"https://{url}"

    base_url = url.rstrip('/')
    timeout = aiohttp.ClientTimeout(total=3)
    found = []

    try:
        connector = aiohttp.TCPConnector(ssl=False, limit=15)
        async with aiohttp.ClientSession(connector=connector, timeout=timeout) as session:
            tasks = []

            for directory in COMMON_DIRS:
                test_url = f"{base_url}{directory}"
                tasks.append(check_directory(session, test_url))

            results = await asyncio.gather(*tasks, return_exceptions=True)

            for i, result in enumerate(results):
                if result is True:
                    found.append(COMMON_DIRS[i])

    except Exception:
        pass

    if found:
        print(f"[DIR] Directories found on {url}: {', '.join(found)}")
        return True

    return False


async def check_directory(session: aiohttp.ClientSession, url: str) -> bool:
    """Check if directory exists"""
    try:
        async with session.get(url, allow_redirects=False) as resp:
            # 200, 301, 302, 401, 403 indicate directory exists
            if resp.status in [200, 301, 302, 401, 403]:
                return True
    except Exception:
        pass
    return False
