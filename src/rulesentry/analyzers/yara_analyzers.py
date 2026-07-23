from __future__ import annotations

import re
from typing import Any

from .base import BaseAnalyzer
from ..core.rule import Issue, IssueCategory, Position, Rule, RuleType, Severity


class YARABroadRegexAnalyzer(BaseAnalyzer):
    """Detect overly broad regex patterns that cause performance issues."""

    @property
    def analyzer_id(self) -> str:
        return "YARA-BROAD-REGEX"

    @property
    def description(self) -> str:
        return "Detects regex patterns that are too broad and may cause performance issues"

    def is_applicable(self, rule: Rule) -> bool:
        return rule.rule_type == RuleType.YARA

    def analyze(self, rule: Rule) -> list[Issue]:
        issues: list[Issue] = []
        dangerous_patterns = [
            (r"\.\*", "Unbounded wildcard .* - extremely broad match"),
            (r"\.\+", "Unbounded wildcard .+ - extremely broad match"),
            (r"\[\s*\]", "Empty character class []"),
            (r"\\w\*", "Unbounded word match \w*"),
            (r"\\s\*", "Unbounded whitespace match \s*"),
            (r"\.\{0,\d{3,}\}", "Very large repetition range"),
            (r"(?i).*", "Case-insensitive unbounded match"),
        ]

        for string_info in rule.strings:
            if string_info["type"] != "regex":
                continue

            definition = string_info["definition"]
            for pattern, reason in dangerous_patterns:
                if re.search(pattern, definition):
                    issues.append(
                        Issue(
                            rule_id=self.analyzer_id,
                            message=f"Broad regex in {string_info['name']}: {reason}",
                            category=IssueCategory.PERFORMANCE,
                            severity=Severity.HIGH,
                            suggestion=(
                                "Anchor the regex, use bounded quantifiers, "
                                "or add more specific character classes"
                            ),
                            documentation_url="https://github.com/VirusTotal/yara/wiki/Performance",
                            metadata={
                                "string_name": string_info["name"],
                                "regex": definition,
                            },
                        )
                    )
                    break

        return issues


class YARAShortStringAnalyzer(BaseAnalyzer):
    """Detect strings that are too short to be unique."""

    @property
    def analyzer_id(self) -> str:
        return "YARA-SHORT-STRING"

    @property
    def description(self) -> str:
        return "Detects strings shorter than 4 bytes which may cause false positives"

    def is_applicable(self, rule: Rule) -> bool:
        return rule.rule_type == RuleType.YARA

    def analyze(self, rule: Rule) -> list[Issue]:
        issues: list[Issue] = []
        for string_info in rule.strings:
            definition = string_info["definition"].strip('"').strip("'")
            if string_info["type"] == "text" and len(definition) < 4:
                issues.append(
                    Issue(
                        rule_id=self.analyzer_id,
                        message=f"String {string_info['name']} is only {len(definition)} chars long",
                        category=IssueCategory.ACCURACY,
                        severity=Severity.MEDIUM,
                        suggestion="Use strings of at least 4 bytes, or combine with other conditions",
                        metadata={"string": definition, "length": len(definition)},
                    )
                )
        return issues


class YARAMITREAnalyzer(BaseAnalyzer):
    """Validate MITRE ATT&CK mappings in metadata."""

    @property
    def analyzer_id(self) -> str:
        return "YARA-MITRE-MAPPING"

    @property
    def description(self) -> str:
        return "Validates MITRE ATT&CK technique references in rule metadata"

    def is_applicable(self, rule: Rule) -> bool:
        return rule.rule_type == RuleType.YARA

    def analyze(self, rule: Rule) -> list[Issue]:
        issues: list[Issue] = []
        meta = rule.metadata

        mitre_tags = [t for t in rule.tags if t.startswith("T")]
        mitre_meta = meta.get("mitre_attack", "") or meta.get("mitre", "")

        if not mitre_tags and not mitre_meta:
            issues.append(
                Issue(
                    rule_id=self.analyzer_id,
                    message="Rule missing MITRE ATT&CK mapping",
                    category=IssueCategory.COMPLIANCE,
                    severity=Severity.MEDIUM,
                    suggestion="Add MITRE technique IDs to tags or metadata (e.g., mitre_attack = 'T1059.001')",
                    documentation_url="https://attack.mitre.org/",
                )
            )
        else:
            all_refs = mitre_tags + (mitre_meta.split(",") if mitre_meta else [])
            for ref in all_refs:
                ref = ref.strip()
                if not re.match(r"^T\d{4}(\.\d{3})?$", ref):
                    issues.append(
                        Issue(
                            rule_id=self.analyzer_id,
                            message=f"Invalid MITRE technique format: '{ref}'",
                            category=IssueCategory.COMPLIANCE,
                            severity=Severity.LOW,
                            suggestion="Use format T#### or T####.### (e.g., T1059.001)",
                        )
                    )

        return issues


class YARAPerformanceAnalyzer(BaseAnalyzer):
    """Analyze rule performance characteristics."""

    @property
    def analyzer_id(self) -> str:
        return "YARA-PERFORMANCE"

    @property
    def description(self) -> str:
        return "Analyzes rule for performance anti-patterns"

    def is_applicable(self, rule: Rule) -> bool:
        return rule.rule_type == RuleType.YARA

    def analyze(self, rule: Rule) -> list[Issue]:
        issues: list[Issue] = []

        if rule.condition and "filesize" not in rule.condition.lower():
            issues.append(
                Issue(
                    rule_id=self.analyzer_id,
                    message="Rule lacks filesize constraint - scans all files regardless of size",
                    category=IssueCategory.PERFORMANCE,
                    severity=Severity.LOW,
                    suggestion="Add 'filesize < XMB' to limit scan scope",
                )
            )

        string_count = len(rule.strings)
        if (
            rule.condition
            and "all of them" in rule.condition.lower()
            and string_count > 10
        ):
            issues.append(
                Issue(
                    rule_id=self.analyzer_id,
                    message=f"'all of them' with {string_count} strings - expensive matching",
                    category=IssueCategory.PERFORMANCE,
                    severity=Severity.MEDIUM,
                    suggestion="Use subset matching or reduce string count",
                )
            )

        imports = re.findall(r'import\s+"(\w+)"', rule.raw_content)
        for imp in imports:
            usage_pattern = rf"\b{imp}\."
            if not re.search(usage_pattern, rule.raw_content):
                issues.append(
                    Issue(
                        rule_id=self.analyzer_id,
                        message=f"Module '{imp}' imported but never used",
                        category=IssueCategory.MAINTAINABILITY,
                        severity=Severity.LOW,
                        suggestion=f'Remove unused import \'import "{imp}"\',
                    )
                )

        return issues


class YARADeadRuleAnalyzer(BaseAnalyzer):
    """Detect rules that are unlikely to fire (dead rules)."""

    @property
    def analyzer_id(self) -> str:
        return "YARA-DEAD-RULE"

    @property
    def description(self) -> str:
        return "Detects rules with contradictory or impossible conditions"

    def is_applicable(self, rule: Rule) -> bool:
        return rule.rule_type == RuleType.YARA

    def analyze(self, rule: Rule) -> list[Issue]:
        issues: list[Issue] = []
        condition = rule.condition or ""

        string_refs = set(re.findall(r"\$(\w+)", condition))
        defined_strings = {s["name"].lstrip("$") for s in rule.strings}
        undefined = string_refs - defined_strings - {"", "*", "@"}

        for ref in undefined:
            if ref and not ref.isdigit():
                issues.append(
                    Issue(
                        rule_id=self.analyzer_id,
                        message=f"Condition references undefined string '${ref}'",
                        category=IssueCategory.ACCURACY,
                        severity=Severity.CRITICAL,
                        suggestion=f"Define string '${ref}' or remove reference from condition",
                    )
                )

        return issues
