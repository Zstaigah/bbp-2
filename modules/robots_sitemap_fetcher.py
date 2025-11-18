"""
Robots.txt and Sitemap Fetcher - Info
Fetches robots.txt and sitemap for reconnaissance
"""
import aiohttp
import asyncio

SEVERITY = "Info"

async def scan_url(url: str) -> bool:
    """Fetch robots.txt and sitemap.xml"""

    if not url.startswith(('http://', 'https://')):
        url = f"https://{url}"

    base_url = url.rstrip('/')
    timeout = aiohttp.ClientTimeout(total=3)
    found = False

    try:
        connector = aiohttp.TCPConnector(ssl=False)
        async with aiohttp.ClientSession(connector=connector, timeout=timeout) as session:

            # Check robots.txt
            async with session.get(f"{base_url}/robots.txt", allow_redirects=False) as resp:
                if resp.status == 200:
                    content = await resp.text()
                    if len(content) > 10:
                        lines = content.split('\n')[:5]
                        print(f"[ROBOTS] robots.txt found on {url} ({len(content)} bytes)")
                        found = True

            # Check sitemap.xml
            async with session.get(f"{base_url}/sitemap.xml", allow_redirects=False) as resp:
                if resp.status == 200:
                    content = await resp.text()
                    if '<urlset' in content or '<sitemapindex' in content:
                        print(f"[SITEMAP] sitemap.xml found on {url}")
                        found = True

    except Exception:
        pass

    return found
