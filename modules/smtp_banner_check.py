"""
SMTP Banner Checker - PossibleVuln
Grabs SMTP banner to identify mail server version
"""
import asyncio

SEVERITY = "PossibleVuln"

async def scan_domain(domain: str) -> bool:
    """Check SMTP banner on common ports"""

    smtp_ports = [25, 587, 465]

    for port in smtp_ports:
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(domain, port),
                timeout=2.0
            )

            # SMTP server sends 220 banner on connection
            banner = await asyncio.wait_for(reader.readline(), timeout=1.0)

            if banner:
                banner_str = banner.decode('utf-8', errors='ignore').strip()
                if banner_str.startswith('220'):
                    print(f"[SMTP] SMTP banner on {domain}:{port}: {banner_str}")
                    writer.close()
                    await writer.wait_closed()
                    return True

            writer.close()
            await writer.wait_closed()

        except Exception:
            continue

    return False
