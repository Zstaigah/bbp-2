"""
HTML Comment Crawler - PossibleVuln
Extracts and analyzes HTML comments for sensitive data
"""
import aiohttp
import asyncio
import re

SEVERITY = "PossibleVuln"

async def scan_url(url: str) -> bool:
    """Crawl HTML comments for sensitive information"""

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

                # Extract HTML comments
                comments = re.findall(r'<!--(.*?)-->', content, re.DOTALL)

                if not comments:
                    return False

                # Look for sensitive patterns
                sensitive_patterns = [
                    r'(?i)(password|passwd|pwd|secret|token|key|api)',
                    r'(?i)(admin|root|user)',
                    r'(?i)(todo|fixme|hack|debug)',
                    r'/api/[a-zA-Z0-9/_-]+',
                    r'[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}',
                ]

                found = []
                for comment in comments:
                    comment = comment.strip()
                    if len(comment) > 10:  # Ignore very short comments
                        for pattern in sensitive_patterns:
                            if re.search(pattern, comment):
                                found.append(comment[:100])  # First 100 chars
                                break

                if found:
                    print(f"[COMMENT] Sensitive HTML comments found on {url}: {len(found)} comments")
                    return True

    except Exception:
        pass

    return False
