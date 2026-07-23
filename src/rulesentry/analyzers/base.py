from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any

from ..core.rule import Issue, Rule


class BaseAnalyzer(ABC):
    """Base class for all rule analyzers."""

    def __init__(self, config: dict[str, Any] | None = None) -> None:
        self.config = config or {}
        self.enabled = self.config.get("enabled", True)

    @property
    @abstractmethod
    def analyzer_id(self) -> str:
        """Unique identifier for this analyzer."""

    @property
    @abstractmethod
    def description(self) -> str:
        """Human-readable description."""

    @abstractmethod
    def analyze(self, rule: Rule) -> list[Issue]:
        """Analyze a rule and return list of issues."""

    def is_applicable(self, rule: Rule) -> bool:
        """Check if this analyzer applies to the given rule type."""
        return True
