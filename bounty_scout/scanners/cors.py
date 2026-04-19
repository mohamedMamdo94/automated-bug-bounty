from __future__ import annotations

import urllib.error

from bounty_scout.models import Finding

from .base import Scanner


class CorsScanner(Scanner):
    name = "cors"

    def scan(self, target: str) -> list[Finding]:
        origin = "https://bounty-scout.invalid"
        try:
            response = self.client.request(target, method="GET", headers={"Origin": origin})
        except (urllib.error.URLError, TimeoutError):
            return []

        allow_origin = response.headers.get("access-control-allow-origin", "")
        allow_credentials = response.headers.get("access-control-allow-credentials", "")

        findings: list[Finding] = []
        if allow_origin == "*":
            findings.append(
                Finding(
                    target=target,
                    check=self.name,
                    title="Wildcard CORS origin",
                    severity="low",
                    evidence="Access-Control-Allow-Origin is '*'.",
                    recommendation="Use an explicit allowlist for origins that need browser access.",
                    metadata={"final_url": response.final_url},
                )
            )

        if allow_origin == origin and allow_credentials.lower() == "true":
            findings.append(
                Finding(
                    target=target,
                    check=self.name,
                    title="Reflected CORS origin with credentials",
                    severity="high",
                    evidence="The response reflected an arbitrary Origin and allowed credentials.",
                    recommendation="Only reflect trusted origins and avoid credentials for untrusted origins.",
                    metadata={"final_url": response.final_url},
                )
            )

        return findings
