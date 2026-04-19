from __future__ import annotations

import ssl
import urllib.error
import urllib.request
from urllib.parse import urlparse

from .models import HttpResponse
from .rate_limit import RateLimiter


class HttpClient:
    def __init__(
        self,
        limiter: RateLimiter,
        timeout: float = 8.0,
        user_agent: str = "bounty-scout/0.1 authorized-security-check",
    ) -> None:
        self.limiter = limiter
        self.timeout = timeout
        self.user_agent = user_agent

    def request(
        self,
        url: str,
        method: str = "GET",
        headers: dict[str, str] | None = None,
        max_body_bytes: int = 8192,
    ) -> HttpResponse:
        self.limiter.wait()
        merged_headers = {"User-Agent": self.user_agent}
        if headers:
            merged_headers.update(headers)

        request = urllib.request.Request(url, method=method.upper(), headers=merged_headers)
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:
                body = response.read(max_body_bytes)
                return HttpResponse(
                    url=url,
                    status=response.status,
                    headers={key.lower(): value for key, value in response.headers.items()},
                    body=body,
                    final_url=response.geturl(),
                )
        except urllib.error.HTTPError as error:
            body = error.read(max_body_bytes)
            return HttpResponse(
                url=url,
                status=error.code,
                headers={key.lower(): value for key, value in error.headers.items()},
                body=body,
                final_url=error.geturl(),
            )


def normalize_url(target: str, default_scheme: str = "https") -> str:
    if "://" not in target:
        return f"{default_scheme}://{target.strip('/')}"
    parsed = urlparse(target)
    return parsed.geturl().rstrip("/")


def tls_context() -> ssl.SSLContext:
    return ssl.create_default_context()
