"""
CORS Policy Checker - PossibleVuln
Checks for misconfigured CORS policies
"""
import aiohttp
import asyncio

SEVERITY = "PossibleVuln"

async def scan_url(url: str) -> bool:
    """Check CORS policy for misconfigurations"""

    if not url.startswith(('http://', 'https://')):
        url = f"https://{url}"

    timeout = aiohttp.ClientTimeout(total=3)
    dangerous_origins = ['https://evil.com', 'http://attacker.com', 'null']

    try:
        connector = aiohttp.TCPConnector(ssl=False)
        async with aiohttp.ClientSession(connector=connector, timeout=timeout) as session:

            for origin in dangerous_origins:
                headers = {'Origin': origin}

                try:
                    async with session.get(url, headers=headers, allow_redirects=False) as resp:
                        acao = resp.headers.get('Access-Control-Allow-Origin', '')
                        acac = resp.headers.get('Access-Control-Allow-Credentials', '')

                        # Check for dangerous CORS configs
                        if acao == '*' or acao == origin or acao == 'null':
                            if acac.lower() == 'true' or acao == '*':
                                print(f"[CORS] Dangerous CORS policy on {url}: ACAO={acao}, ACAC={acac}")
                                return True

                except Exception:
                    continue

    except Exception:
        pass

    return False
