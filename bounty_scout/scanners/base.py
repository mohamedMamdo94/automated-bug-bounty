from __future__ import annotations

from abc import ABC, abstractmethod

from bounty_scout.http_client import HttpClient
from bounty_scout.models import Finding


class Scanner(ABC):
    name: str

    def __init__(self, client: HttpClient) -> None:
        self.client = client

    @abstractmethod
    def scan(self, target: str) -> list[Finding]:
        raise NotImplementedError
