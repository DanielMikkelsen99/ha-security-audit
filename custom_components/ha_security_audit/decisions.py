"""Risks the user has accepted, and which findings are new since the last audit.

No Home Assistant imports, so it can be tested on its own.

A decision covers what the finding was about at that moment, not the kind of
finding for ever: accept one webhook and a second one still shows up.
"""

from __future__ import annotations

from datetime import date
import re
from typing import Any

from .const import SEVERITY_ORDER

# Placeholders that change by themselves and say nothing about what is affected.
_VOLATILE = {"count", "days", "max_days", "error", "version"}
_LINE_RE = re.compile(r":\d+(?= \()")  # "configuration.yaml:12 (password)": lines move


def subjects(placeholders: dict[str, str]) -> set[str]:
    """What a finding is about: the users, apps, integrations … it names."""
    return {
        _LINE_RE.sub("", item.strip())
        for key, value in placeholders.items()
        if key not in _VOLATILE
        for item in str(value).split(", ")
        if item.strip()
    }


def _grown(finding: Any, severity: str, items: list[str]) -> bool:
    """True if the finding is more serious, or is about more, than before."""
    worse = SEVERITY_ORDER.index(finding.severity) < SEVERITY_ORDER.index(severity)
    return worse or bool(subjects(finding.placeholders) - set(items))


def _record(finding: Any) -> dict[str, Any]:
    return {"severity": finding.severity, "items": sorted(subjects(finding.placeholders))}


class AcceptedRisks:
    """Findings the user has looked at and accepted, with a note and maybe an end date."""

    def __init__(self, data: dict[str, dict[str, Any]] | None = None) -> None:
        self.data: dict[str, dict[str, Any]] = dict(data or {})

    def accept(self, finding: Any, note: str, until: str | None, today: date) -> None:
        self.data[finding.key] = {
            **_record(finding),
            "title": finding.title or finding.key,
            "note": note.strip(),
            "accepted": today.isoformat(),
            "until": until or None,
        }

    def withdraw(self, keys: list[str]) -> None:
        for key in keys:
            self.data.pop(key, None)

    def covers(self, finding: Any) -> bool:
        """True while the finding is still what was accepted."""
        record = self.data.get(finding.key)
        return record is not None and not _grown(finding, record["severity"], record["items"])

    def expire(self, today: date) -> list[str]:
        """Drop decisions whose last day has passed. Returns their keys."""
        old = [key for key, r in self.data.items() if r.get("until") and r["until"] < today.isoformat()]
        self.withdraw(old)
        return old


class KnownFindings:
    """What the last complete audit found, to tell what is new (also after a restart)."""

    def __init__(self, data: dict[str, Any] | None = None) -> None:
        data = data or {}
        self.score: int | None = data.get("score")
        self.findings: dict[str, dict[str, Any]] = data.get("findings", {})

    @property
    def data(self) -> dict[str, Any]:
        return {"score": self.score, "findings": self.findings}

    def update(
        self, active: list[Any], accepted: list[Any], score: int, *, undecided: set[str], expired: list[str]
    ) -> list[Any]:
        """Remember this audit. Returns the active findings that are new or have grown.

        `undecided`: findings whose check could not run; what was known about them stays.
        `expired`: accepted risks that just ran out; they count as new again.
        """
        before = {key: r for key, r in self.findings.items() if key not in expired}
        first = self.score is None
        new = [
            f for f in active
            if f.key not in before or _grown(f, before[f.key]["severity"], before[f.key]["items"])
        ]
        self.findings = {key: r for key, r in before.items() if key in undecided}
        self.findings |= {f.key: _record(f) for f in [*active, *accepted]}
        self.score = score
        return [] if first else new
