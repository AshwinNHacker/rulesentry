from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from enum import Enum, auto
from pathlib import Path
from typing import Any, Optional


class RuleType(Enum):
    YARA = auto()
    SIGMA = auto()


class Severity(Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class IssueCategory(Enum):
    PERFORMANCE = "performance"
    ACCURACY = "accuracy"
    SECURITY = "security"
    MAINTAINABILITY = "maintainability"
    COMPLIANCE = "compliance"
    STYLE = "style"


@dataclass(frozen=True)
class Position:
    line: int
    column: int
    offset: int = 0


@dataclass(frozen=True)
class Issue:
    rule_id: str
    message: str
    category: IssueCategory
    severity: Severity
    position: Optional[Position] = None
    suggestion: Optional[str] = None
    documentation_url: Optional[str] = None
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "message": self.message,
            "category": self.category.value,
            "severity": self.severity.value,
            "position": (
                {
                    "line": self.position.line,
                    "column": self.position.column,
                }
                if self.position
                else None
            ),
            "suggestion": self.suggestion,
            "documentation_url": self.documentation_url,
            "metadata": self.metadata,
        }


@dataclass
class Rule:
    path: Path
    rule_type: RuleType
    raw_content: str
    name: str
    metadata: dict[str, Any] = field(default_factory=dict)
    tags: list[str] = field(default_factory=list)
    strings: list[dict[str, Any]] = field(default_factory=list)
    condition: Optional[str] = None
    logsource: Optional[dict[str, Any]] = None
    detection: Optional[dict[str, Any]] = None
    ast: Optional[Any] = None
    issues: list[Issue] = field(default_factory=list)

    @property
    def content_hash(self) -> str:
        return hashlib.sha256(self.raw_content.encode()).hexdigest()[:16]

    def add_issue(self, issue: Issue) -> None:
        self.issues.append(issue)

    @property
    def has_critical_issues(self) -> bool:
        return any(i.severity == Severity.CRITICAL for i in self.issues)

    @property
    def issue_count_by_severity(self) -> dict[str, int]:
        counts: dict[str, int] = {}
        for issue in self.issues:
            counts[issue.severity.value] = counts.get(issue.severity.value, 0) + 1
        return counts
