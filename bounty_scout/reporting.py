from __future__ import annotations

import json
from pathlib import Path

from .models import Finding


def write_json_report(path: str | Path, findings: list[Finding]) -> None:
    output = Path(path)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(
        json.dumps([finding.to_dict() for finding in findings], indent=2, sort_keys=True),
        encoding="utf-8",
    )


def write_lines(path: str | Path, values: list[str]) -> None:
    output = Path(path)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text("\n".join(values) + ("\n" if values else ""), encoding="utf-8")
