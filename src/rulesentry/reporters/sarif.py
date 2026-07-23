from __future__ import annotations

import json
from typing import Any

from ..core.rule import Issue, Rule, Severity


class SARIFReporter:
    """Generate SARIF output for GitHub/CodeQL integration."""

    def __init__(self, tool_name: str = "RuleSentry") -> None:
        self.tool_name = tool_name

    def generate(self, rules: list[Rule]) -> dict[str, Any]:
        all_results: list[dict[str, Any]] = []
        all_rules_meta: dict[str, dict[str, Any]] = {}

        for rule in rules:
            if not rule.issues:
                continue

            for issue in rule.issues:
                result = {
                    "ruleId": issue.rule_id,
                    "message": {
                        "text": issue.message,
                        "markdown": f"**{issue.rule_id}**: {issue.message}",
                    },
                    "level": self._severity_to_level(issue.severity),
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {
                                    "uri": str(rule.path),
                                    "uriBaseId": "%SRCROOT%",
                                },
                                "region": {
                                    "startLine": issue.position.line if issue.position else 1,
                                    "startColumn": issue.position.column if issue.position else 1,
                                },
                            }
                        }
                    ],
                    "properties": {
                        "category": issue.category.value,
                        "suggestion": issue.suggestion,
                    },
                }
                all_results.append(result)

                if issue.rule_id not in all_rules_meta:
                    all_rules_meta[issue.rule_id] = {
                        "id": issue.rule_id,
                        "name": issue.rule_id,
                        "shortDescription": {"text": issue.message},
                    }

        return {
            "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": self.tool_name,
                            "informationUri": "https://github.com/your-org/rulesentry",
                            "rules": list(all_rules_meta.values()),
                        }
                    },
                    "results": all_results,
                }
            ]
            if all_results
            else [
                {
                    "tool": {"driver": {"name": self.tool_name}},
                    "results": [],
                }
            ],
        }

    def _severity_to_level(self, severity: Severity) -> str:
        mapping = {
            Severity.CRITICAL: "error",
            Severity.HIGH: "error",
            Severity.MEDIUM: "warning",
            Severity.LOW: "note",
            Severity.INFO: "none",
        }
        return mapping.get(severity, "warning")

    def write(self, rules: list[Rule], output_path: str) -> None:
        with open(output_path, "w") as f:
            json.dump(self.generate(rules), f, indent=2)
