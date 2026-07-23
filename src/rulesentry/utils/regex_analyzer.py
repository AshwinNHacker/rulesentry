from __future__ import annotations

import re
from typing import Any


class RegexAnalyzer:
    """Analyze regex patterns for performance and correctness issues."""

    @staticmethod
    def analyze_pattern(pattern: str) -> dict[str, Any]:
        """Analyze a regex pattern and return metrics."""
        result = {
            "is_broad": False,
            "has_backtracking_risk": False,
            "has_anchors": False,
            "estimated_complexity": "low",
            "warnings": [],
        }

        # Check for anchors
        if pattern.startswith("^") or pattern.endswith("$"):
            result["has_anchors"] = True
        if pattern.startswith("\\A") or pattern.endswith("\\Z"):
            result["has_anchors"] = True

        # Check for broad patterns
        broad_patterns = [r"\.\*", r"\.\+", r"\[\s*\]", r"\\w\*", r"\\s\*"]
        for bp in broad_patterns:
            if re.search(bp, pattern):
                result["is_broad"] = True
                result["warnings"].append(f"Broad pattern detected: {bp}")

        # Check for backtracking risks
        backtracking_patterns = [
            r"\(\.\*\)\+",
            r"\(\.\+\)\+",
            r"\(\[\^\]\]\*\)\+",
        ]
        for btp in backtracking_patterns:
            if re.search(btp, pattern):
                result["has_backtracking_risk"] = True
                result["warnings"].append(f"Potential backtracking risk: {btp}")

        # Estimate complexity
        if result["has_backtracking_risk"]:
            result["estimated_complexity"] = "very_high"
        elif result["is_broad"]:
            result["estimated_complexity"] = "high"
        elif len(pattern) > 200:
            result["estimated_complexity"] = "medium"

        return result
