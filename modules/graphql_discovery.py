"""
GraphQL Discovery - Info
Detects GraphQL endpoints
"""
import aiohttp
import asyncio

SEVERITY = "Info"

GRAPHQL_PATHS = [
    '/graphql',
    '/api/graphql',
    '/v1/graphql',
    '/query',
    '/api/query',
    '/gql',
    '/api/gql'
]

GRAPHQL_TEST_QUERY = '{"query":"{ __schema { types { name } } }"}'

async def scan_url(url: str) -> bool:
    """Discover GraphQL endpoints"""

    if not url.startswith(('http://', 'https://')):
        url = f"https://{url}"

    base_url = url.rstrip('/')
    timeout = aiohttp.ClientTimeout(total=3)
    found = []

    try:
        connector = aiohttp.TCPConnector(ssl=False, limit=10)
        async with aiohttp.ClientSession(connector=connector, timeout=timeout) as session:
            tasks = []

            for path in GRAPHQL_PATHS:
                test_url = f"{base_url}{path}"
                tasks.append(check_graphql(session, test_url))

            results = await asyncio.gather(*tasks, return_exceptions=True)

            for i, result in enumerate(results):
                if result is True:
                    found.append(GRAPHQL_PATHS[i])

    except Exception:
        pass

    if found:
        print(f"[GRAPHQL] GraphQL endpoints found on {url}: {', '.join(found)}")
        return True

    return False


async def check_graphql(session: aiohttp.ClientSession, url: str) -> bool:
    """Check if endpoint is GraphQL"""
    try:
        headers = {'Content-Type': 'application/json'}

        # Try POST with introspection query
        async with session.post(url, data=GRAPHQL_TEST_QUERY, headers=headers, allow_redirects=False) as resp:
            if resp.status == 200:
                content = await resp.text()
                if '__schema' in content or 'data' in content:
                    return True

        # Try GET
        async with session.get(url, allow_redirects=False) as resp:
            if resp.status in [200, 400, 405]:
                content = await resp.text()
                if 'graphql' in content.lower() or 'query' in content.lower():
                    return True

    except Exception:
        pass
    return False
