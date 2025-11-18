"""
Exposed File Finder - ActiveVuln
Checks for commonly exposed sensitive files
"""
import aiohttp
import asyncio

SEVERITY = "ActiveVuln"

# Common sensitive files to check
SENSITIVE_FILES = [
    '.env',
    '.git/config',
    'config.php',
    'database.yml',
    'wp-config.php',
    '.aws/credentials',
    'credentials.json',
    'id_rsa',
    '.htpasswd',
    'backup.sql',
    'dump.sql'
]

async def scan_url(url: str) -> bool:
    """Check for exposed sensitive files"""

    if not url.startswith(('http://', 'https://')):
        url = f"https://{url}"

    base_url = url.rstrip('/')
    found = []

    connector = aiohttp.TCPConnector(limit=20, limit_per_host=10, ttl_dns_cache=300)
    timeout = aiohttp.ClientTimeout(total=3)

    try:
        async with aiohttp.ClientSession(connector=connector, timeout=timeout) as session:
            tasks = []

            for file_path in SENSITIVE_FILES:
                test_url = f"{base_url}/{file_path}"
                tasks.append(check_file(session, test_url))

            results = await asyncio.gather(*tasks, return_exceptions=True)

            for i, result in enumerate(results):
                if result is True:
                    found.append(SENSITIVE_FILES[i])

    except Exception:
        pass

    if found:
        print(f"[EXPOSED] Found exposed files on {url}: {', '.join(found)}")
        return True

    return False


async def check_file(session: aiohttp.ClientSession, url: str) -> bool:
    """Check if a specific file exists"""
    try:
        async with session.get(url, allow_redirects=False, ssl=False) as resp:
            if resp.status == 200:
                return True
    except Exception:
        pass
    return False
