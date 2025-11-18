"""
XML-RPC Detector - Info
Detects WordPress XML-RPC endpoint
"""
import aiohttp
import asyncio

SEVERITY = "Info"

async def scan_url(url: str) -> bool:
    """Detect XML-RPC endpoint (WordPress)"""

    if not url.startswith(('http://', 'https://')):
        url = f"https://{url}"

    base_url = url.rstrip('/')
    xmlrpc_url = f"{base_url}/xmlrpc.php"

    timeout = aiohttp.ClientTimeout(total=3)

    try:
        connector = aiohttp.TCPConnector(ssl=False)
        async with aiohttp.ClientSession(connector=connector, timeout=timeout) as session:

            # Try GET request
            async with session.get(xmlrpc_url, allow_redirects=False) as resp:
                if resp.status == 405:  # Method Not Allowed = endpoint exists
                    print(f"[XMLRPC] XML-RPC endpoint found on {url}")
                    return True

                content = await resp.text()
                if 'XML-RPC' in content:
                    print(f"[XMLRPC] XML-RPC endpoint found on {url}")
                    return True

    except Exception:
        pass

    return False
