from __future__ import annotations

import urllib.error

from bounty_scout.models import Finding

from .base import Scanner


SECURITY_HEADERS = {
    "strict-transport-security": (
        "Missing HTTP Strict Transport Security",
        "Add Strict-Transport-Security on HTTPS responses after confirming all subdomains support HTTPS.",
    ),
    "content-security-policy": (
        "Missing Content Security Policy",
        "Add a restrictive Content-Security-Policy to reduce script injection impact.",
    ),
    "x-content-type-options": (
        "Missing X-Content-Type-Options",
        "Add X-Content-Type-Options: nosniff.",
    ),
    "referrer-policy": (
        "Missing Referrer-Policy",
        "Add a Referrer-Policy appropriate for the application.",
    ),
    "permissions-policy": (
        "Missing Permissions-Policy",
        "Add Permissions-Policy to limit browser features that the site does not need.",
    ),
}


class HeadersScanner(Scanner):
    name = "headers"

    def scan(self, target: str) -> list[Finding]:
        try:
            response = self.client.request(target, method="GET")
        except (urllib.error.URLError, TimeoutError) as error:
            return [
                Finding(
                    target=target,
                    check=self.name,
                    title="HTTP request failed",
                    severity="info",
                    evidence=str(error),
                    recommendation="Confirm the target is reachable and in scope.",
                )
            ]

        findings: list[Finding] = []
        for header, (title, recommendation) in SECURITY_HEADERS.items():
            if header not in response.headers:
                severity = "low"
                if header in {"strict-transport-security", "content-security-policy"}:
                    severity = "medium"
                findings.append(
                    Finding(
                        target=target,
                        check=self.name,
                        title=title,
                        severity=severity,
                        evidence=f"Header not present on HTTP {response.status} response.",
                        recommendation=recommendation,
                        metadata={"final_url": response.final_url},
                    )
                )

        return findings
