from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlparse


@dataclass(frozen=True, slots=True)
class ScopeRule:
    raw: str
    host: str
    wildcard: bool = False
    scheme: str | None = None
    exact: bool = False


class Scope:
    def __init__(self, rules: list[ScopeRule]) -> None:
        if not rules:
            raise ValueError("scope must contain at least one rule")
        self.rules = rules

    @classmethod
    def from_file(cls, path: str | Path) -> "Scope":
        rules: list[ScopeRule] = []
        for line in Path(path).read_text(encoding="utf-8").splitlines():
            value = line.strip()
            if not value or value.startswith("#"):
                continue
            rules.append(parse_scope_rule(value))
        return cls(rules)

    def contains(self, target: str) -> bool:
        parsed = urlparse(target if "://" in target else f"//{target}", scheme="")
        host = (parsed.hostname or target).strip(".").lower()
        scheme = parsed.scheme.lower() if parsed.scheme else None

        for rule in self.rules:
            if rule.scheme and scheme and rule.scheme != scheme:
                continue
            if rule.exact:
                if host == rule.host:
                    return True
                continue
            if rule.wildcard:
                if host.endswith(f".{rule.host}") and host != rule.host:
                    return True
            elif host == rule.host or host.endswith(f".{rule.host}"):
                return True
        return False

    def require(self, target: str) -> None:
        if not self.contains(target):
            raise ValueError(f"target is outside scope: {target}")


def parse_scope_rule(value: str) -> ScopeRule:
    parsed = urlparse(value if "://" in value else f"//{value}", scheme="")
    host = (parsed.hostname or value).strip(".").lower()
    if not host:
        raise ValueError(f"invalid scope rule: {value}")

    wildcard = host.startswith("*.")
    if wildcard:
        host = host[2:]

    return ScopeRule(
        raw=value,
        host=host,
        wildcard=wildcard,
        scheme=parsed.scheme.lower() if parsed.scheme else None,
        exact=bool(parsed.scheme),
    )
