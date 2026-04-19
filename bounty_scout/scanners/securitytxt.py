from __future__ import annotations

import urllib.error

from bounty_scout.models import Finding

from .base import Scanner


class SecurityTxtScanner(Scanner):
    name = "securitytxt"

    def scan(self, target: str) -> list[Finding]:
        security_url = f"{target.rstrip('/')}/.well-known/security.txt"
        try:
            response = self.client.request(security_url, method="GET", max_body_bytes=4096)
        except (urllib.error.URLError, TimeoutError):
            return []

        if response.status == 200 and b"Contact:" in response.body:
            return [
                Finding(
                    target=target,
                    check=self.name,
                    title="security.txt published",
                    severity="info",
                    evidence="Found /.well-known/security.txt with a Contact field.",
                    recommendation="Use this contact path for responsible disclosure when program rules allow it.",
                    metadata={"url": response.final_url},
                )
            ]

        return [
            Finding(
                target=target,
                check=self.name,
                title="security.txt not found or incomplete",
                severity="info",
                evidence=f"HTTP status {response.status}; Contact field was not detected.",
                recommendation="For your own assets, publish security.txt to guide vulnerability reporting.",
                metadata={"url": response.final_url},
            )
        ]
