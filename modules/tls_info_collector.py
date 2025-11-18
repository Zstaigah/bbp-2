"""
TLS Info Collector - Info
Collects TLS/SSL certificate information
"""
import asyncio
import ssl
import socket

SEVERITY = "Info"

async def scan_domain(domain: str) -> bool:
    """Collect TLS certificate information"""

    try:
        # Create SSL context
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE

        # Perform handshake in executor (blocking operation)
        loop = asyncio.get_event_loop()
        cert_info = await loop.run_in_executor(
            None,
            get_cert_info,
            domain,
            443,
            context
        )

        if cert_info:
            subject = dict(x[0] for x in cert_info.get('subject', []))
            issuer = dict(x[0] for x in cert_info.get('issuer', []))

            print(f"[TLS] Certificate on {domain}: Subject={subject.get('commonName', 'N/A')}, "
                  f"Issuer={issuer.get('organizationName', 'N/A')}")
            return True

    except Exception:
        pass

    return False


def get_cert_info(hostname: str, port: int, context: ssl.SSLContext) -> dict:
    """Blocking function to get certificate info"""
    try:
        with socket.create_connection((hostname, port), timeout=2) as sock:
            with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                return ssock.getpeercert()
    except Exception:
        return None
