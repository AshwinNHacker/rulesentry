# RuleSentry

> Detection-as-Code Linter for Sigma/YARA Rules

RuleSentry is a production-grade static analysis tool that catches bad detection rules before they reach your SIEM, EDR, or threat hunting platform. It combines traditional static analysis, machine learning, and real sample validation to ensure your Sigma and YARA rules are performant, accurate, and well-documented.

## Features

- **Broad Regex Detection**: Identifies unbounded wildcards, catastrophic backtracking risks, and ReDoS patterns
- **MITRE Mapping Validation**: Ensures ATT&CK technique IDs are present, correctly formatted, and mapped to tactics
- **Dead Rule Detection**: Finds rules with contradictory conditions or undefined string references
- **Performance Analysis**: Flags missing filesize constraints, expensive `all of them` conditions, and unused imports
- **ML Quality Scoring**: Uses fine-tuned CodeBERT to predict rule quality and flag problematic patterns
- **Sample Validation**: Tests YARA rules against real malware and benign corpora to verify detection capability
- **SARIF Output**: Native GitHub Security tab / CodeQL integration
- **CI/CD Ready**: GitHub Actions workflow included

## Quick Start

```bash
# Install
pip install rulesentry

# Basic lint
rulesentry rules/

# Full analysis with sample validation
rulesentry rules/ --validate-samples --fail-on high

# SARIF output for GitHub
rulesentry rules/ --format sarif --output results.sarif
```

## Requirements

- Python 3.10+
- Optional: YARA-X (for YARA parsing), Sigma CLI (for Sigma conversion)
- Optional: GPU for ML model inference (CPU works fine)

## Architecture

```
Parser -> AST Builder -> Static Analysis Engine
       -> ML Pipeline (CodeBERT) -> Sample Validator
       -> Reporter (SARIF/JSON/Text)
```

## Configuration

Create `.rulesentry.yml` in your repo root:

```yaml
analyzers:
  YARA-BROAD-REGEX:
    enabled: true
    max_wildcard_length: 10
  SIGMA-MITRE-MAPPING:
    enabled: true
    require_tactic_tags: true
  ML-RULE-QUALITY:
    enabled: true
    model_path: "microsoft/codebert-base"
    quality_threshold: 0.3

sample_validation:
  malware_path: "./samples/malware"
  benign_path: "./samples/benign"
  min_malware_hits: 1
  max_benign_hits: 0
```

## License

MIT License - see LICENSE
