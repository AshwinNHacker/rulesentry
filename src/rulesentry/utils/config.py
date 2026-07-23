from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml


class Config:
    """Load and manage RuleSentry configuration."""

    DEFAULT_CONFIG_PATHS = [
        ".rulesentry.yml",
        ".rulesentry.yaml",
        "rulesentry.yml",
        "rulesentry.yaml",
    ]

    def __init__(self, path: Path | None = None) -> None:
        self._data: dict[str, Any] = {}
        if path:
            self.load(path)
        else:
            self._load_default()

    def _load_default(self) -> None:
        for config_path in self.DEFAULT_CONFIG_PATHS:
            p = Path(config_path)
            if p.exists():
                self.load(p)
                break

    def load(self, path: Path) -> None:
        with open(path) as f:
            self._data = yaml.safe_load(f) or {}

    def get(self, key: str, default: Any = None) -> Any:
        keys = key.split(".")
        value = self._data
        for k in keys:
            if isinstance(value, dict):
                value = value.get(k)
                if value is None:
                    return default
            else:
                return default
        return value

    def get_analyzer_config(self, analyzer_id: str) -> dict[str, Any]:
        analyzers = self._data.get("analyzers", {})
        return analyzers.get(analyzer_id, {})
