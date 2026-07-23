from __future__ import annotations

import hashlib
from typing import Any

from .base import BaseAnalyzer
from ..core.rule import Issue, IssueCategory, Rule, Severity


class SimilarityAnalyzer(BaseAnalyzer):
    """Detect duplicate or near-duplicate rules."""

    def __init__(self, config: dict[str, Any] | None = None) -> None:
        super().__init__(config)
        self._known_hashes: set[str] = set()

    @property
    def analyzer_id(self) -> str:
        return "RULE-SIMILARITY"

    @property
    def description(self) -> str:
        return "Detects duplicate or near-duplicate rules"

    def analyze(self, rule: Rule) -> list[Issue]:
        issues: list[Issue] = []

        normalized = self._normalize(rule.raw_content)
        content_hash = hashlib.sha256(normalized.encode()).hexdigest()

        if content_hash in self._known_hashes:
            issues.append(
                Issue(
                    rule_id=self.analyzer_id,
                    message="Rule appears to be a duplicate or near-duplicate",
                    category=IssueCategory.MAINTAINABILITY,
                    severity=Severity.LOW,
                    suggestion="Consider merging with existing rule or adding unique detection logic",
                )
            )
        else:
            self._known_hashes.add(content_hash)

        return issues

    def _normalize(self, content: str) -> str:
        lines: list[str] = []
        for line in content.split("\n"):
            line = line.strip()
            if line.startswith("//") or line.startswith("#"):
                continue
            if any(k in line.lower() for k in ["date =", "modified =", "author ="]):
                continue
            lines.append(line)
        return "\n".join(lines)
