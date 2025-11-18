"""
SSH Version Probe - PossibleVuln
Grabs SSH banner to detect version
"""
import asyncio

SEVERITY = "PossibleVuln"

async def scan_domain(domain: str) -> bool:
    """Probe SSH version banner"""

    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(domain, 22),
            timeout=2.0
        )

        # SSH server sends banner immediately
        banner = await asyncio.wait_for(reader.readline(), timeout=1.0)

        if banner:
            banner_str = banner.decode('utf-8', errors='ignore').strip()
            if banner_str.startswith('SSH-'):
                print(f"[SSH] SSH banner on {domain}: {banner_str}")
                writer.close()
                await writer.wait_closed()
                return True

        writer.close()
        await writer.wait_closed()

    except Exception:
        pass

    return False
