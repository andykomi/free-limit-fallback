"""Конфигурация проекта и профили строгости."""

from __future__ import annotations

import copy
from pathlib import Path
from typing import Any

from .util import GostError, load_json, write_json

PROFILES = ("P0", "P1", "P2", "P3")

PROFILE_REQUIRED: dict[str, list[str]] = {
    "P0": [],
    "P1": [
        "SECURITY.md",
        "docs/security/SECURITY-REQUIREMENTS.md",
    ],
    "P2": [
        "SECURITY.md",
        "docs/security/SECURITY-REQUIREMENTS.md",
        "docs/security/ARCHITECTURE.md",
        "docs/security/THREAT-MODEL.md",
        "docs/security/VULNERABILITY-REGISTER.md",
        "docs/security/TEST-REPORT.md",
    ],
    "P3": [
        "SECURITY.md",
        "docs/security/SECURITY-REQUIREMENTS.md",
        "docs/security/ARCHITECTURE.md",
        "docs/security/THREAT-MODEL.md",
        "docs/security/VULNERABILITY-REGISTER.md",
        "docs/security/TEST-REPORT.md",
        "docs/security/CODE-REVIEW.md",
        "docs/security/ORG-POLICIES.md",
    ],
}

DEFAULTS: dict[str, Any] = {
    "schemaVersion": 2,
    "standard": "ГОСТ Р 56939-2024",
    "project": {
        "name": "",
        "version": "0.0.0",
        "owner": "",
        "profile": "P2",
    },
    "scope": {"exclude": []},
    "requiredArtifacts": [],
    "organizational": {},
    "triage": ".gost/triage.json",
    "excludeDirs": [
        ".git",
        ".hg",
        ".svn",
        ".gost/reports",
        ".gost/cache",
        ".venv",
        "venv",
        "env",
        "node_modules",
        "dist",
        "build",
        "target",
        "__pycache__",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
    ],
    "excludeGlobs": [
        "*.pyc",
        "*.pyo",
        "*.class",
        "*.jar",
        "*.zip",
        "*.tar",
        "*.tar.gz",
        "*.tgz",
        "*.7z",
        "*.png",
        "*.jpg",
        "*.jpeg",
        "*.gif",
        "*.pdf",
        "*.odt",
        "*.docx",
        "*.xlsx",
    ],
    "secretScan": {
        "enabled": True,
        "maxFileBytes": 1_048_576,
        "entropyThreshold": 3.5,
        "failOn": "high",
        "triage": ".gost/triage.json",
        "history": True,
        "historyMaxCommits": 200,
        "historyMaxBytes": 20000000,
        "historyTimeoutSeconds": 120,
    },
    "sast": {
        "enabled": True,
        "failOn": "high",
        "triage": ".gost/triage.json",
        "external": [],
    },
    "deps": {
        "enabled": True,
        "failOnUnpinned": True,
        "failOn": "high",
        "online": False,
        "requirePinnedActions": True,
        "triage": ".gost/triage.json",
    },
    "sbom": {
        "enabled": True,
        "require": True,
        "path": "docs/security/SBOM.json",
        "defaults": {
            "attack_surface": "no",
            "security_function": "no",
        },
        "components": {},
    },
    "source": {
        "requireClean": True,
        "requireSignedTags": False,
        "signaturePolicy": "report",
    },
    "tests": {
        "command": [],
        "timeoutSeconds": 300,
        "required": False,
    },
    "build": {
        "command": [],
        "timeoutSeconds": 900,
        "required": False,
        "outputDir": "dist",
    },
    "release": {
        "requireSbom": True,
        "requireHashes": True,
    },
}

SEVERITY_ORDER = ("critical", "high", "medium", "low", "info")


def _merge(base: dict, override: dict) -> dict:
    result = copy.deepcopy(base)
    for key, value in override.items():
        if isinstance(value, dict) and isinstance(result.get(key), dict):
            result[key] = _merge(result[key], value)
        else:
            result[key] = copy.deepcopy(value)
    return result


def load_config(root: Path) -> dict:
    """Читает .gost/config.json поверх значений по умолчанию."""
    path = root / ".gost" / "config.json"
    data = load_json(path, {})
    if not isinstance(data, dict):
        raise GostError(f"{path}: ожидается JSON-объект")
    cfg = _merge(DEFAULTS, data)
    cfg["_root"] = str(root)
    cfg["_path"] = str(path)
    validate_config(cfg)
    return cfg


def save_config(root: Path, cfg: dict) -> Path:
    path = root / ".gost" / "config.json"
    clean = {k: v for k, v in cfg.items() if not k.startswith("_")}
    write_json(path, clean)
    return path


def profile(cfg: dict) -> str:
    value = str(cfg.get("project", {}).get("profile", "P2")).upper()
    if value not in PROFILES:
        raise GostError(f"Неизвестный профиль {value}; допустимо: {', '.join(PROFILES)}")
    return value


def required_artifacts(cfg: dict) -> list[str]:
    configured = cfg.get("requiredArtifacts") or []
    if configured:
        return [str(x) for x in configured]
    return list(PROFILE_REQUIRED[profile(cfg)])


def validate_config(cfg: dict) -> None:
    profile(cfg)
    for item in cfg.get("scope", {}).get("exclude", []) or []:
        process = str(item.get("process", ""))
        if not process.startswith("5."):
            raise GostError(f"scope.exclude: некорректный номер процесса {process!r}")
        if not str(item.get("reason", "")).strip():
            raise GostError(f"scope.exclude: процесс {process} исключён без обоснования")
    for key in ("tests", "build"):
        command = cfg.get(key, {}).get("command") or []
        if command and (not isinstance(command, list) or not all(isinstance(x, str) for x in command)):
            raise GostError(f"{key}.command: ожидается массив строк (без shell)")
    for key in ("secretScan", "sast", "deps"):
        fail_on = cfg.get(key, {}).get("failOn", "high")
        if fail_on not in SEVERITY_ORDER:
            raise GostError(f"{key}.failOn: {fail_on!r}; допустимо: {', '.join(SEVERITY_ORDER)}")
    for artifact, ref in (cfg.get("organizational") or {}).items():
        if not str(artifact).startswith("5."):
            raise GostError(f"organizational: некорректный номер артефакта {artifact!r}")
        if not str(ref).strip():
            raise GostError(f"organizational: для {artifact} не указан документ")


def severity_at_or_above(value: str, threshold: str) -> bool:
    if threshold == "info":
        return True
    if value not in SEVERITY_ORDER or threshold not in SEVERITY_ORDER:
        return False
    return SEVERITY_ORDER.index(value) <= SEVERITY_ORDER.index(threshold)
