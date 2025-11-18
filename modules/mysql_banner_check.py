"""
MySQL Banner Checker - PossibleVuln
Attempts to grab MySQL version banner
"""
import asyncio

SEVERITY = "PossibleVuln"

async def scan_domain(domain: str) -> bool:
    """Check MySQL banner on common port"""

    try:
        # Attempt MySQL connection on port 3306
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(domain, 3306),
            timeout=2.0
        )

        # Read MySQL handshake packet (first 4 bytes are packet length + sequence)
        data = await asyncio.wait_for(reader.read(100), timeout=1.0)

        if data and len(data) > 10:
            # MySQL handshake starts with protocol version
            if data[4] == 10 or data[4] == 9:  # Protocol version 10 or 9
                # Extract version string (null-terminated after protocol byte)
                version_bytes = []
                for i in range(5, min(len(data), 50)):
                    if data[i] == 0:
                        break
                    version_bytes.append(data[i])

                if version_bytes:
                    version = bytes(version_bytes).decode('latin-1', errors='ignore')
                    print(f"[MYSQL] MySQL version detected on {domain}: {version}")
                    writer.close()
                    await writer.wait_closed()
                    return True

        writer.close()
        await writer.wait_closed()

    except Exception:
        pass

    return False
