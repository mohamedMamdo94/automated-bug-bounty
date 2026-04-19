# Adding Checks

Bounty Scout checks should be safe for production systems and acceptable under normal bug bounty program rules.

## Rules

- Do not send exploit chains or destructive payloads.
- Do not brute force credentials, tokens, paths, parameters, or rate limits.
- Do not write, delete, or mutate server-side state.
- Keep requests minimal and respect the global rate limiter.
- Return evidence that a human can verify.
- Prefer a lower severity unless impact is clearly demonstrated without exploitation.

## Create A Scanner

Add a file under `bounty_scout/scanners/`:

```python
from __future__ import annotations

from bounty_scout.models import Finding

from .base import Scanner


class ExampleScanner(Scanner):
    name = "example"

    def scan(self, target: str) -> list[Finding]:
        response = self.client.request(target, method="GET")
        if "example-header" not in response.headers:
            return [
                Finding(
                    target=target,
                    check=self.name,
                    title="Example header missing",
                    severity="info",
                    evidence="example-header was not present.",
                    recommendation="Add the header if it is required by your policy.",
                )
            ]
        return []
```

Then register it in `bounty_scout/scanners/__init__.py`.

## Test It

Add a unit test under `tests/` and run:

```bash
python -m unittest discover -s tests
```
