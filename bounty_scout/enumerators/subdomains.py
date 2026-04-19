from __future__ import annotations

import socket
from pathlib import Path

from bounty_scout.rate_limit import RateLimiter
from bounty_scout.scope import Scope


def load_wordlist(path: str | Path) -> list[str]:
    words: list[str] = []
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        value = line.strip().lower()
        if not value or value.startswith("#"):
            continue
        words.append(value)
    return words


def enumerate_subdomains(
    domain: str,
    wordlist_path: str | Path,
    scope: Scope,
    limiter: RateLimiter,
) -> list[str]:
    base = domain.strip(".").lower()
    scope.require(base)
    discovered: list[str] = []

    for word in load_wordlist(wordlist_path):
        candidate = f"{word}.{base}"
        if not scope.contains(candidate):
            continue
        limiter.wait()
        if resolves(candidate):
            discovered.append(candidate)

    return sorted(set(discovered))


def resolves(hostname: str) -> bool:
    try:
        socket.getaddrinfo(hostname, None, proto=socket.IPPROTO_TCP)
        return True
    except socket.gaierror:
        return False
