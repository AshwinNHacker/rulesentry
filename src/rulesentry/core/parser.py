from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Optional

import yaml

from .rule import Rule, RuleType


class YARAParser:
    """Parse YARA rules using yara-x or fallback regex parser."""

    def __init__(self) -> None:
        try:
            import yara_x

            self._yara_x = yara_x
            self._has_yara_x = True
        except ImportError:
            self._has_yara_x = False

    def parse(self, path: Path) -> Rule:
        content = path.read_text(encoding="utf-8", errors="replace")

        name_match = re.search(r"rule\s+(\w+)", content)
        name = name_match.group(1) if name_match else "unknown"

        metadata = self._extract_metadata(content)
        strings = self._extract_strings(content)

        condition_match = re.search(
            r"condition\s*:\s*(.*?)(?=\n\s*}\s*$|\Z)",
            content,
            re.DOTALL,
        )
        condition = condition_match.group(1).strip() if condition_match else None

        rule = Rule(
            path=path,
            rule_type=RuleType.YARA,
            raw_content=content,
            name=name,
            metadata=metadata,
            strings=strings,
            condition=condition,
        )

        if self._has_yara_x:
            try:
                rule.ast = self._yara_x.compile(content)
            except Exception:
                pass

        return rule

    def _extract_metadata(self, content: str) -> dict[str, Any]:
        meta: dict[str, Any] = {}
        meta_match = re.search(
            r"meta\s*:\s*(.*?)(?=\s*strings\s*:|condition\s*:|$)",
            content,
            re.DOTALL,
        )
        if meta_match:
            meta_text = meta_match.group(1)
            for line in meta_text.split("\n"):
                line = line.strip()
                if "=" in line and not line.startswith("//"):
                    key, val = line.split("=", 1)
                    key = key.strip()
                    val = val.strip().strip('"').strip("'")
                    meta[key] = val
        return meta

    def _extract_strings(self, content: str) -> list[dict[str, Any]]:
        strings: list[dict[str, Any]] = []
        strings_match = re.search(
            r"strings\s*:\s*(.*?)(?=\s*condition\s*:|$)",
            content,
            re.DOTALL,
        )
        if strings_match:
            str_text = strings_match.group(1)
            for line in str_text.split("\n"):
                line = line.strip()
                if line.startswith("$") and "=" in line:
                    name, definition = line.split("=", 1)
                    name = name.strip()
                    definition = definition.strip()

                    string_info = {
                        "name": name,
                        "definition": definition,
                        "type": self._classify_string_type(definition),
                        "modifiers": self._extract_modifiers(definition),
                    }
                    strings.append(string_info)
        return strings

    def _classify_string_type(self, definition: str) -> str:
        definition = definition.strip()
        if definition.startswith("/") and definition.endswith("/"):
            return "regex"
        elif definition.startswith("{") and definition.endswith("}"):
            return "hex"
        elif definition.startswith('"') and definition.endswith('"'):
            return "text"
        return "unknown"

    def _extract_modifiers(self, definition: str) -> list[str]:
        modifiers: list[str] = []
        parts = definition.split()
        known_mods = {
            "nocase",
            "wide",
            "ascii",
            "xor",
            "base64",
            "base64wide",
            "fullword",
            "private",
        }
        for part in parts[1:]:
            clean = part.strip()
            if clean in known_mods:
                modifiers.append(clean)
        return modifiers


class SigmaParser:
    """Parse Sigma rules using PySigma or fallback YAML parser."""

    def parse(self, path: Path) -> Rule:
        content = path.read_text(encoding="utf-8", errors="replace")
        data = yaml.safe_load(content) or {}

        return Rule(
            path=path,
            rule_type=RuleType.SIGMA,
            raw_content=content,
            name=data.get("title", "unknown"),
            metadata={
                "id": data.get("id"),
                "status": data.get("status"),
                "description": data.get("description"),
                "author": data.get("author"),
                "date": data.get("date"),
                "modified": data.get("modified"),
                "level": data.get("level"),
            },
            tags=data.get("tags", []),
            logsource=data.get("logsource"),
            detection=data.get("detection"),
        )
