from __future__ import annotations

import math
from typing import Any

from .base import BaseAnalyzer
from ..core.rule import Issue, IssueCategory, Rule, Severity


class MLRuleQualityAnalyzer(BaseAnalyzer):
    """Use ML to predict rule quality and detect problematic patterns."""

    def __init__(self, config: dict[str, Any] | None = None) -> None:
        super().__init__(config)
        self._model = None
        self._tokenizer = None
        self._load_model()

    def _load_model(self) -> None:
        try:
            from transformers import AutoModelForSequenceClassification, AutoTokenizer

            model_path = self.config.get("model_path", "microsoft/codebert-base")
            self._tokenizer = AutoTokenizer.from_pretrained(model_path)
            self._model = AutoModelForSequenceClassification.from_pretrained(
                model_path, num_labels=3
            )
        except Exception:
            self.enabled = False

    @property
    def analyzer_id(self) -> str:
        return "ML-RULE-QUALITY"

    @property
    def description(self) -> str:
        return "ML-based prediction of rule quality score"

    def analyze(self, rule: Rule) -> list[Issue]:
        if not self.enabled or self._model is None:
            return []

        issues: list[Issue] = []

        entropy_score = self._calculate_entropy(rule.raw_content)
        if entropy_score > 6.5:
            issues.append(
                Issue(
                    rule_id=self.analyzer_id,
                    message=f"High content entropy ({entropy_score:.2f}) - may indicate obfuscated strings",
                    category=IssueCategory.ACCURACY,
                    severity=Severity.LOW,
                    metadata={"entropy": entropy_score},
                )
            )

        try:
            quality_score = self._predict_quality(rule.raw_content)
            if quality_score < 0.3:
                issues.append(
                    Issue(
                        rule_id=self.analyzer_id,
                        message=f"Low predicted rule quality score: {quality_score:.2f}",
                        category=IssueCategory.ACCURACY,
                        severity=Severity.MEDIUM,
                        suggestion="Review rule structure, metadata completeness, and detection logic",
                        metadata={"quality_score": quality_score},
                    )
                )
        except Exception:
            pass

        return issues

    def _calculate_entropy(self, data: str) -> float:
        if not data:
            return 0.0
        entropy = 0.0
        for x in range(256):
            p_x = float(data.count(chr(x))) / len(data)
            if p_x > 0:
                entropy += -p_x * math.log(p_x, 2)
        return entropy

    def _predict_quality(self, content: str) -> float:
        import torch

        inputs = self._tokenizer(
            content[:512],
            return_tensors="pt",
            truncation=True,
            max_length=512,
        )
        with torch.no_grad():
            outputs = self._model(**inputs)
            probs = torch.softmax(outputs.logits, dim=-1)
            return probs[0][2].item()
