from __future__ import annotations

import socket
from datetime import datetime
from urllib.parse import urlparse

from bounty_scout.http_client import tls_context
from bounty_scout.models import Finding

from .base import Scanner


class TlsScanner(Scanner):
    name = "tls"

    def scan(self, target: str) -> list[Finding]:
        parsed = urlparse(target)
        if parsed.scheme != "https":
            return []

        hostname = parsed.hostname
        if not hostname:
            return []

        try:
            cert = fetch_certificate(hostname, parsed.port or 443, self.client.timeout)
        except (OSError, TimeoutError, ValueError) as error:
            return [
                Finding(
                    target=target,
                    check=self.name,
                    title="TLS handshake failed",
                    severity="info",
                    evidence=str(error),
                    recommendation="Confirm the host presents a valid TLS certificate.",
                )
            ]

        not_after = cert.get("notAfter")
        findings: list[Finding] = []
        if not_after:
            try:
                expires = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z")
                days_left = (expires - datetime.utcnow()).days
                if days_left < 30:
                    findings.append(
                        Finding(
                            target=target,
                            check=self.name,
                            title="TLS certificate expires soon",
                            severity="medium" if days_left < 7 else "low",
                            evidence=f"Certificate expires in {days_left} days.",
                            recommendation="Renew and deploy the TLS certificate before expiration.",
                            metadata={"not_after": not_after},
                        )
                    )
            except ValueError:
                pass

        return findings


def fetch_certificate(hostname: str, port: int, timeout: float) -> dict:
    context = tls_context()
    with socket.create_connection((hostname, port), timeout=timeout) as raw_socket:
        with context.wrap_socket(raw_socket, server_hostname=hostname) as tls_socket:
            return tls_socket.getpeercert()
