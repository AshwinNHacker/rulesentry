from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import requests


class MITRECache:
    """Cache and validate MITRE ATT&CK technique/tactic data."""

    ATTACK_URL = "https://raw.githubusercontent.com/mitre/cti/master/enterprise-attack/enterprise-attack.json"

    def __init__(self, cache_dir: Path | None = None) -> None:
        self.cache_dir = cache_dir or Path.home() / ".cache" / "rulesentry"
        self.cache_dir.mkdir(parents=True, exist_ok=True)
        self._techniques: dict[str, dict[str, Any]] = {}
        self._tactics: dict[str, dict[str, Any]] = {}
        self._load_cache()

    def _load_cache(self) -> None:
        cache_file = self.cache_dir / "mitre_attack.json"
        if cache_file.exists():
            with open(cache_file) as f:
                data = json.load(f)
                self._techniques = data.get("techniques", {})
                self._tactics = data.get("tactics", {})

    def _save_cache(self) -> None:
        cache_file = self.cache_dir / "mitre_attack.json"
        with open(cache_file, "w") as f:
            json.dump(
                {"techniques": self._techniques, "tactics": self._tactics},
                f,
                indent=2,
            )

    def refresh(self) -> None:
        """Download latest MITRE ATT&CK data."""
        try:
            response = requests.get(self.ATTACK_URL, timeout=30)
            response.raise_for_status()
            data = response.json()

            for obj in data.get("objects", []):
                if obj.get("type") == "attack-pattern":
                    ext_refs = obj.get("external_references", [])
                    for ref in ext_refs:
                        if ref.get("source_name") == "mitre-attack":
                            tid = ref.get("external_id", "")
                            if tid.startswith("T"):
                                self._techniques[tid] = {
                                    "name": obj.get("name", ""),
                                    "description": obj.get("description", ""),
                                    "tactics": [
                                        r.get("phase_name", "")
                                        for r in ext_refs
                                        if r.get("source_name") == "mitre-attack"
                                    ],
                                }
                elif obj.get("type") == "x-mitre-tactic":
                    ext_refs = obj.get("external_references", [])
                    for ref in ext_refs:
                        if ref.get("source_name") == "mitre-attack":
                            tid = ref.get("external_id", "")
                            if tid.startswith("TA"):
                                self._tactics[tid] = {
                                    "name": obj.get("name", ""),
                                    "shortname": obj.get("x_mitre_shortname", ""),
                                }

            self._save_cache()
        except Exception:
            pass

    def is_valid_technique(self, technique_id: str) -> bool:
        return technique_id.upper() in self._techniques

    def is_valid_tactic(self, tactic_id: str) -> bool:
        return tactic_id.upper() in self._tactics

    def get_technique_name(self, technique_id: str) -> str:
        tech = self._techniques.get(technique_id.upper(), {})
        return tech.get("name", "")
