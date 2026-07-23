from __future__ import annotations

import subprocess
import tempfile
from pathlib import Path
from typing import Any

from ..core.rule import Issue, IssueCategory, Rule, RuleType, Severity


class SampleValidator:
    """Validate rules against real malware and benign samples."""

    def __init__(self, config: dict[str, Any] | None = None) -> None:
        self.config = config or {}
        self.malware_samples = Path(
            self.config.get("malware_path", "./samples/malware")
        )
        self.benign_samples = Path(
            self.config.get("benign_path", "./samples/benign")
        )
        self.min_malware_hits = self.config.get("min_malware_hits", 1)
        self.max_benign_hits = self.config.get("max_benign_hits", 0)

    def validate(self, rule: Rule) -> list[Issue]:
        issues: list[Issue] = []

        if rule.rule_type == RuleType.YARA:
            issues.extend(self._validate_yara(rule))
        elif rule.rule_type == RuleType.SIGMA:
            issues.extend(self._validate_sigma(rule))

        return issues

    def _validate_yara(self, rule: Rule) -> list[Issue]:
        issues: list[Issue] = []

        with tempfile.NamedTemporaryFile(mode="w", suffix=".yar", delete=False) as f:
            f.write(rule.raw_content)
            rule_path = f.name

        try:
            if self.malware_samples.exists():
                malware_hits = self._run_yara(rule_path, self.malware_samples)
                if malware_hits < self.min_malware_hits:
                    issues.append(
                        Issue(
                            rule_id="SAMPLE-VALIDATION",
                            message=f"Rule matched only {malware_hits} malware samples (min: {self.min_malware_hits})",
                            category=IssueCategory.ACCURACY,
                            severity=Severity.HIGH,
                            suggestion="Rule may be too specific or target wrong malware family",
                            metadata={
                                "malware_hits": malware_hits,
                                "min_required": self.min_malware_hits,
                            },
                        )
                    )

            if self.benign_samples.exists():
                benign_hits = self._run_yara(rule_path, self.benign_samples)
                if benign_hits > self.max_benign_hits:
                    issues.append(
                        Issue(
                            rule_id="SAMPLE-VALIDATION",
                            message=f"Rule matched {benign_hits} benign samples (max allowed: {self.max_benign_hits})",
                            category=IssueCategory.ACCURACY,
                            severity=Severity.CRITICAL,
                            suggestion="Rule generates false positives - review strings and conditions",
                            metadata={
                                "benign_hits": benign_hits,
                                "max_allowed": self.max_benign_hits,
                            },
                        )
                    )

        finally:
            Path(rule_path).unlink(missing_ok=True)

        return issues

    def _run_yara(self, rule_path: str, sample_dir: Path) -> int:
        try:
            result = subprocess.run(
                ["yara", "-r", rule_path, str(sample_dir)],
                capture_output=True,
                text=True,
                timeout=300,
            )
            return len([line for line in result.stdout.split("\n") if line.strip()])
        except (subprocess.TimeoutExpired, FileNotFoundError):
            return 0

    def _validate_sigma(self, rule: Rule) -> list[Issue]:
        issues: list[Issue] = []

        try:
            result = subprocess.run(
                ["sigma", "convert", "-t", "splunk", str(rule.path)],
                capture_output=True,
                text=True,
                timeout=60,
            )
            if result.returncode != 0:
                issues.append(
                    Issue(
                        rule_id="SAMPLE-VALIDATION",
                        message=f"Sigma rule conversion failed: {result.stderr[:200]}",
                        category=IssueCategory.ACCURACY,
                        severity=Severity.CRITICAL,
                        suggestion="Fix rule syntax or field mappings",
                    )
                )
        except FileNotFoundError:
            pass

        return issues
