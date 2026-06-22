"""Shared data types for the auditor."""
from __future__ import annotations

from dataclasses import dataclass
from enum import IntEnum


class Severity(IntEnum):
    LOW = 1
    MEDIUM = 2
    HIGH = 3

    @property
    def tag(self) -> str:
        return {Severity.HIGH: "[HIGH]", Severity.MEDIUM: "[MED ]", Severity.LOW: "[LOW ]"}[self]


@dataclass(frozen=True)
class Finding:
    rule_id: str
    severity: Severity
    message: str
    location: str | None = None  # e.g. job name, or None for workflow-level
