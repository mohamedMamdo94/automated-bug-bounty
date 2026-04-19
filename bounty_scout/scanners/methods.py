from __future__ import annotations

import urllib.error

from bounty_scout.models import Finding

from .base import Scanner


RISKY_METHODS = {"PUT", "DELETE", "TRACE", "CONNECT", "PATCH"}


class MethodsScanner(Scanner):
    name = "methods"

    def scan(self, target: str) -> list[Finding]:
        try:
            response = self.client.request(target, method="OPTIONS")
        except (urllib.error.URLError, TimeoutError):
            return []

        allow = response.headers.get("allow", "")
        methods = {method.strip().upper() for method in allow.split(",") if method.strip()}
        risky = sorted(methods.intersection(RISKY_METHODS))
        if not risky:
            return []

        return [
            Finding(
                target=target,
                check=self.name,
                title="Potentially risky HTTP methods advertised",
                severity="medium",
                evidence=f"Allow header includes: {', '.join(risky)}.",
                recommendation="Disable methods that are not required, or enforce strict authorization.",
                metadata={"methods": sorted(methods), "final_url": response.final_url},
            )
        ]
