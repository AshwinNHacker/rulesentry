from __future__ import annotations

import re
from typing import Any

from .base import BaseAnalyzer
from ..core.rule import Issue, IssueCategory, Rule, RuleType, Severity


class SigmaLogsourceAnalyzer(BaseAnalyzer):
    """Validate Sigma logsource definitions."""

    @property
    def analyzer_id(self) -> str:
        return "SIGMA-LOGSOURCE"

    @property
    def description(self) -> str:
        return "Validates logsource configuration for backend compatibility"

    def is_applicable(self, rule: Rule) -> bool:
        return rule.rule_type == RuleType.SIGMA

    def analyze(self, rule: Rule) -> list[Issue]:
        issues: list[Issue] = []
        logsource = rule.logsource or {}

        if not logsource:
            issues.append(
                Issue(
                    rule_id=self.analyzer_id,
                    message="Rule missing logsource definition",
                    category=IssueCategory.COMPLIANCE,
                    severity=Severity.CRITICAL,
                    suggestion="Add logsource: { product: ..., service: ..., category: ... }",
                )
            )
            return issues

        required = ["product", "category", "service"]
        present = [k for k in required if k in logsource]

        if len(present) < 1:
            issues.append(
                Issue(
                    rule_id=self.analyzer_id,
                    message="Logsource must specify at least product, category, or service",
                    category=IssueCategory.COMPLIANCE,
                    severity=Severity.HIGH,
                )
            )

        if logsource.get("category") == "*" or logsource.get("product") == "*":
            issues.append(
                Issue(
                    rule_id=self.analyzer_id,
                    message="Wildcard logsource (*) - rule will match all logs",
                    category=IssueCategory.PERFORMANCE,
                    severity=Severity.MEDIUM,
                    suggestion="Narrow logsource to specific product/category",
                )
            )

        return issues


class SigmaDetectionLogicAnalyzer(BaseAnalyzer):
    """Analyze Sigma detection logic quality."""

    @property
    def analyzer_id(self) -> str:
        return "SIGMA-DETECTION-LOGIC"

    @property
    def description(self) -> str:
        return "Checks for common detection logic anti-patterns"

    def is_applicable(self, rule: Rule) -> bool:
        return rule.rule_type == RuleType.SIGMA

    def analyze(self, rule: Rule) -> list[Issue]:
        issues: list[Issue] = []
        detection = rule.detection or {}

        if not detection:
            issues.append(
                Issue(
                    rule_id=self.analyzer_id,
                    message="Rule missing detection section",
                    category=IssueCategory.ACCURACY,
                    severity=Severity.CRITICAL,
                )
            )
            return issues

        condition = detection.get("condition", "")
        if isinstance(condition, str):
            or_count = condition.lower().count(" or ")
            and_count = condition.lower().count(" and ")

            if or_count > 3 and and_count == 0:
                issues.append(
                    Issue(
                        rule_id=self.analyzer_id,
                        message=f"Condition has {or_count} ORs and 0 ANDs - very broad matching",
                        category=IssueCategory.ACCURACY,
                        severity=Severity.HIGH,
                        suggestion="Add AND conditions to reduce false positives",
                    )
                )

        for key, value in detection.items():
            if key == "condition":
                continue
            if isinstance(value, dict):
                str_val = str(value)
                if len(str_val) < 10 and "or" not in str_val.lower():
                    issues.append(
                        Issue(
                            rule_id=self.analyzer_id,
                            message=f"Selection '{key}' uses exact match on short value - may be too specific",
                            category=IssueCategory.ACCURACY,
                            severity=Severity.LOW,
                            suggestion="Consider using contains, startswith, or regex for flexibility",
                        )
                    )

        return issues


class SigmaMITREAnalyzer(BaseAnalyzer):
    """Validate MITRE ATT&CK tags in Sigma rules."""

    @property
    def analyzer_id(self) -> str:
        return "SIGMA-MITRE-MAPPING"

    @property
    def description(self) -> str:
        return "Validates MITRE ATT&CK technique tags"

    def is_applicable(self, rule: Rule) -> bool:
        return rule.rule_type == RuleType.SIGMA

    def analyze(self, rule: Rule) -> list[Issue]:
        issues: list[Issue] = []
        tags = rule.tags

        attack_tags = [t for t in tags if t.startswith("attack.")]

        if not attack_tags:
            issues.append(
                Issue(
                    rule_id=self.analyzer_id,
                    message="Rule missing MITRE ATT&CK tags",
                    category=IssueCategory.COMPLIANCE,
                    severity=Severity.MEDIUM,
                    suggestion="Add attack.t#### tags (e.g., attack.t1059.001)",
                    documentation_url="https://github.com/SigmaHQ/sigma/wiki/Tags",
                )
            )
        else:
            for tag in attack_tags:
                technique = tag.replace("attack.", "")
                if not re.match(r"^t\d{4}(\.\d{3})?$", technique, re.I):
                    issues.append(
                        Issue(
                            rule_id=self.analyzer_id,
                            message=f"Invalid MITRE tag format: '{tag}'",
                            category=IssueCategory.COMPLIANCE,
                            severity=Severity.LOW,
                            suggestion="Use format attack.t#### or attack.t####.###",
                        )
                    )

        tactic_tags = [t for t in tags if t.startswith("attack.") and not re.match(r"attack\.t\d", t)]
        if attack_tags and not tactic_tags:
            issues.append(
                Issue(
                    rule_id=self.analyzer_id,
                    message="MITRE technique tags present but no tactic tags",
                    category=IssueCategory.COMPLIANCE,
                    severity=Severity.LOW,
                    suggestion="Add tactic tags like attack.execution, attack.persistence",
                )
            )

        return issues


class SigmaFieldMappingAnalyzer(BaseAnalyzer):
    """Detect unknown or non-standard field names."""

    COMMON_FIELDS = {
        "EventID",
        "Channel",
        "Provider_Name",
        "ComputerName",
        "SubjectUserName",
        "TargetUserName",
        "ProcessName",
        "CommandLine",
        "ParentProcessName",
        "ParentCommandLine",
        "Image",
        "TargetImage",
        "SourceImage",
        "CallTrace",
        "GrantedAccess",
        "TargetObject",
        "EventType",
        "RuleName",
        "UtcTime",
        "ProcessGuid",
        "ProcessId",
        "User",
        "LogonGuid",
        "LogonId",
        "TerminalSessionId",
        "IntegrityLevel",
        "Hashes",
        "ParentProcessGuid",
        "ParentProcessId",
        "ParentUser",
        "src_ip",
        "dst_ip",
        "src_port",
        "dst_port",
        "protocol",
        "host",
        "service",
        "action",
        "status",
        "query",
    }

    @property
    def analyzer_id(self) -> str:
        return "SIGMA-FIELD-MAPPING"

    @property
    def description(self) -> str:
        return "Flags potentially non-standard field names"

    def is_applicable(self, rule: Rule) -> bool:
        return rule.rule_type == RuleType.SIGMA

    def analyze(self, rule: Rule) -> list[Issue]:
        issues: list[Issue] = []
        detection = rule.detection or {}

        def extract_fields(obj: Any) -> set[str]:
            fields: set[str] = set()
            if isinstance(obj, dict):
                for k, v in obj.items():
                    if k != "condition":
                        fields.add(k)
                    fields.update(extract_fields(v))
            elif isinstance(obj, list):
                for item in obj:
                    fields.update(extract_fields(item))
            return fields

        fields = extract_fields(detection)
        unknown = fields - self.COMMON_FIELDS

        for field in unknown:
            if not field.startswith(("field", "selection")):
                issues.append(
                    Issue(
                        rule_id=self.analyzer_id,
                        message=f"Potentially non-standard field: '{field}'",
                        category=IssueCategory.MAINTAINABILITY,
                        severity=Severity.LOW,
                        suggestion="Verify field name is correct for target log source",
                        metadata={"field": field},
                    )
                )

        return issues
