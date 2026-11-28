"""Поиск секретов в исходном коде и конфигурации без передачи данных в сеть."""

from __future__ import annotations

import re
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable

from .config import severity_at_or_above
from .triage import Triage
from .util import (
    GostError,
    is_probably_binary,
    iter_files,
    read_text,
    redact,
    relative,
    sha256_text,
    shannon_entropy,
)

_FINDING_FIELDS = ("rule", "severity", "path", "line", "preview", "fingerprint", "commit", "verdict", "reason", "owner")

PLACEHOLDERS = (
    "example",
    "sample",
    "dummy",
    "fake",
    "test",
    "changeme",
    "change-me",
    "your_",
    "your-",
    "placeholder",
    "redacted",
    "replace",
    "todo",
    "fixme",
    "none",
    "null",
    "true",
    "false",
    "****",
    "xxxx",
    "<",
    ">",
    "${",
    "{{",
    "%(",
    "os.environ",
    "process.env",
    "getenv",
    "secrets.",
    "config.",
    "env.",
)


@dataclass(frozen=True)
class Rule:
    id: str
    severity: str
    regex: re.Pattern[str]
    description: str
    generic: bool = False


RULES: tuple[Rule, ...] = (
    Rule(
        "private-key",
        "critical",
        re.compile(r"-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----"),
        "Закрытый ключ в репозитории",
    ),
    Rule(
        "aws-access-key",
        "high",
        re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
        "AWS access key ID",
    ),
    Rule(
        "aws-secret-key",
        "high",
        re.compile(
            r"(?i)aws_secret_access_key\s*[:=]\s*[\"']?([A-Za-z0-9/+=]{40})"
        ),
        "AWS secret access key",
    ),
    Rule(
        "github-token",
        "high",
        re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b"),
        "GitHub token",
    ),
    Rule(
        "gitlab-token",
        "high",
        re.compile(r"\bglpat-[A-Za-z0-9_-]{20,}\b"),
        "GitLab token",
    ),
    Rule(
        "slack-token",
        "high",
        re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"),
        "Slack token",
    ),
    Rule(
        "google-api-key",
        "high",
        re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"),
        "Google API key",
    ),
    Rule(
        "stripe-key",
        "high",
        re.compile(r"\b(?:sk|rk)_(?:live|test)_[0-9A-Za-z]{16,}\b"),
        "Stripe secret key",
    ),
    Rule(
        "openai-key",
        "high",
        re.compile(r"\bsk-[A-Za-z0-9]{20,}\b"),
        "API key формата OpenAI",
    ),
    Rule(
        "jwt",
        "high",
        re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
        "JSON Web Token",
    ),
    Rule(
        "connection-string",
        "high",
        re.compile(
            r"(?i)\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp|mssql)://"
            r"[^\s\"']+:[^\s\"'@]+@"
        ),
        "Строка подключения с паролем",
    ),
    Rule(
        "telegram-bot-token",
        "high",
        re.compile(r"\b\d{8,10}:[A-Za-z0-9_-]{35}\b"),
        "Telegram bot token",
    ),
    Rule(
        "authorization-bearer",
        "high",
        re.compile(r"(?i)\bauthorization\s*:\s*bearer\s+([A-Za-z0-9._~+/-]{20,}=*)"),
        "Bearer token в заголовке",
    ),
    Rule(
        "generic-assignment",
        "medium",
        re.compile(
            r"(?i)\b(password|passwd|pwd|secret|token|api[_-]?key|apikey|"
            r"access[_-]?key|private[_-]?key)\b\s*[:=]\s*[\"']([^\"'\s]{8,})[\"']"
        ),
        "Похоже на присваивание секрета",
        generic=True,
    ),
    Rule(
        "generic-yaml",
        "medium",
        re.compile(
            r"(?im)^\s*(password|passwd|pwd|secret|token|api[_-]?key|apikey|"
            r"access[_-]?key|private[_-]?key)\s*:\s*([^\s#]{8,})\s*$"
        ),
        "Похоже на секрет в YAML/INI",
        generic=True,
    ),
)


def _placeholder(value: str) -> bool:
    lowered = value.lower()
    return any(marker in lowered for marker in PLACEHOLDERS)


def _value(match: re.Match[str]) -> str:
    if "value" in match.re.groupindex:
        return match.group("value")
    if match.lastindex:
        return match.group(match.lastindex) or match.group(0)
    return match.group(0)


def _preview(match: re.Match[str]) -> str:
    if "name" in match.re.groupindex and "value" in match.re.groupindex:
        return f"{match.group('name')} = {redact(match.group('value'))}"
    return redact(match.group(0))


@dataclass
class SecretFinding:
    rule: str
    severity: str
    path: str
    line: int
    preview: str
    fingerprint: str
    commit: str = ""
    verdict: str = "untriaged"
    reason: str = ""
    owner: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule": self.rule,
            "severity": self.severity,
            "path": self.path,
            "line": self.line,
            "preview": self.preview,
            "fingerprint": self.fingerprint,
            "commit": self.commit,
            "verdict": self.verdict,
            "reason": self.reason,
            "owner": self.owner,
        }


def scan_text(
    text: str,
    path: str,
    entropy_threshold: float,
    triage: Triage,
) -> tuple[list[SecretFinding], list[SecretFinding], list[dict[str, Any]]]:
    findings: list[SecretFinding] = []
    suppressed: list[SecretFinding] = []
    expired: list[dict[str, Any]] = []
    seen: set[tuple[str, int, str]] = set()
    for number, line in enumerate(text.splitlines(), 1):
        if len(line) > 4000:
            line = line[:4000]
        for rule in RULES:
            for match in rule.regex.finditer(line):
                value = _value(match)
                if rule.generic:
                    if _placeholder(value):
                        continue
                    if shannon_entropy(value) < entropy_threshold:
                        continue
                fingerprint = sha256_text(f"{rule.id}:{value}")[:16]
                key = (rule.id, number, fingerprint)
                if key in seen:
                    continue
                seen.add(key)
                finding = SecretFinding(
                    rule.id,
                    rule.severity,
                    path,
                    number,
                    _preview(match),
                    fingerprint,
                )
                entry, expired_entries = triage.secret(rule.id, path, fingerprint)
                for item in expired_entries:
                    expired.append({"kind": "secret", **item.to_dict(), "path_found": path})
                if entry is None:
                    findings.append(finding)
                elif entry.verdict in ("false_positive",):
                    finding.verdict = entry.verdict
                    finding.reason = entry.reason
                    finding.owner = entry.owner
                    suppressed.append(finding)
                else:
                    finding.verdict = entry.verdict
                    finding.reason = entry.reason
                    finding.owner = entry.owner
                    findings.append(finding)
    return findings, suppressed, expired


def scan_history(root: Path, cfg: dict, triage: Triage) -> dict[str, Any]:
    """Поиск секретов в истории git: удалённый из файла секрет остаётся в коммитах.

    Сканируются только добавленные строки (`+`), значение маскируется, отчёт
    содержит короткий хэш коммита. История читается локально, данные в сеть не
    передаются.
    """
    settings = cfg.get("secretScan", {})
    empty: dict[str, Any] = {
        "available": False,
        "enabled": False,
        "findings": [],
        "suppressed": [],
        "expired": [],
        "commits": 0,
        "scanned": 0,
        "note": "",
    }
    if not settings.get("history", True):
        return {**empty, "available": True, "note": "сканирование истории отключено"}
    if not (root / ".git").is_dir():
        return {**empty, "note": "нет git-репозитория"}
    limit = int(settings.get("historyMaxCommits", 200))
    max_bytes = int(settings.get("historyMaxBytes", 20_000_000))
    threshold = float(settings.get("entropyThreshold", 3.5))
    command = [
        "git",
        "log",
        "--all",
        "--no-merges",
        "--no-renames",
        "--unified=0",
        "--no-color",
        f"-n{max(limit, 1)}",
        "--abbrev=12",
        "--format=@@@%h",
        "-p",
    ]
    try:
        proc = subprocess.run(
            command,
            cwd=str(root),
            capture_output=True,
            text=True,
            errors="replace",
            timeout=int(settings.get("historyTimeoutSeconds", 120)),
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {**empty, "note": f"git недоступен: {exc}"}
    if proc.returncode != 0:
        return {**empty, "note": f"git log завершился с кодом {proc.returncode}"}

    findings: list[SecretFinding] = []
    suppressed: list[SecretFinding] = []
    expired: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    commits: set[str] = set()
    scanned = 0
    processed = 0
    commit = ""
    path = ""
    for raw in proc.stdout.splitlines():
        processed += len(raw) + 1
        if processed > max_bytes:
            break
        if raw.startswith("@@@"):
            commit = raw[3:].strip()
            continue
        if raw.startswith("+++ "):
            path = raw[4:].strip()
            if path.startswith("b/"):
                path = path[2:]
            if path == "/dev/null":
                path = ""
            continue
        if not raw.startswith("+") or raw.startswith("+++"):
            continue
        if not path or len(raw) <= 1:
            continue
        scanned += 1
        found, hidden, stale = scan_text(raw[1:], path, threshold, triage)
        expired.extend(stale)
        for item in found + hidden:
            key = (item.rule, item.fingerprint)
            if key in seen:
                continue
            seen.add(key)
            item.commit = commit
            item.line = 0
            if item.verdict == "false_positive":
                suppressed.append(item)
            else:
                findings.append(item)
        if found:
            commits.add(commit)
    return {
        "available": True,
        "enabled": True,
        "findings": [f.to_dict() for f in findings],
        "suppressed": [f.to_dict() for f in suppressed],
        "expired": expired,
        "commits": len(commits),
        "scanned": scanned,
        "note": f"проанализировано добавленных строк: {scanned}",
    }


def scan(
    root: Path,
    cfg: dict,
    triage: Triage,
    paths: Iterable[Path] | None = None,
) -> dict[str, Any]:
    settings = cfg.get("secretScan", {})
    if not settings.get("enabled", True):
        return {"enabled": False, "findings": [], "suppressed": [], "expired": [], "scanned": 0}
    max_bytes = int(settings.get("maxFileBytes", 1_048_576))
    threshold = float(settings.get("entropyThreshold", 3.5))
    findings: list[SecretFinding] = []
    suppressed: list[SecretFinding] = []
    expired: list[dict[str, Any]] = []
    scanned = 0
    errors: list[str] = []
    candidates = paths if paths is not None else iter_files(
        root,
        exclude_dirs=cfg.get("excludeDirs", []),
        exclude_globs=cfg.get("excludeGlobs", []),
    )
    for path in candidates:
        try:
            if path.is_symlink() or is_probably_binary(path):
                continue
            if path.stat().st_size > max_bytes:
                continue
            text = read_text(path, max_bytes)
            if text is None:
                continue
            scanned += 1
            found, hidden, stale = scan_text(text, relative(root, path), threshold, triage)
            findings.extend(found)
            suppressed.extend(hidden)
            expired.extend(stale)
        except OSError as exc:
            errors.append(f"{relative(root, path)}: {exc}")
    history = scan_history(root, cfg, triage)
    current = {(f.rule, f.fingerprint) for f in findings + suppressed}
    history_findings = [f for f in history["findings"] if (f["rule"], f["fingerprint"]) not in current]
    history_suppressed = [f for f in history["suppressed"] if (f["rule"], f["fingerprint"]) not in current]
    history["findings"] = history_findings
    history["suppressed"] = history_suppressed
    history["note"] = (
        history["note"] + "; новое в истории: " + str(len(history_findings))
        if history.get("available")
        else history["note"]
    )
    findings.extend(SecretFinding(**{k: v for k, v in item.items() if k in _FINDING_FIELDS}) for item in history_findings)
    suppressed.extend(
        SecretFinding(**{k: v for k, v in item.items() if k in _FINDING_FIELDS}) for item in history_suppressed
    )
    expired.extend(history["expired"])
    fail_on = str(settings.get("failOn", "high"))
    return {
        "enabled": True,
        "findings": [f.to_dict() for f in findings],
        "suppressed": [f.to_dict() for f in suppressed],
        "expired": expired,
        "scanned": scanned,
        "errors": errors,
        "history": history,
        "blocking": [
            f.to_dict()
            for f in findings
            if f.verdict == "confirmed"
            or (
                f.verdict == "untriaged"
                and severity_at_or_above(f.severity, fail_on)
            )
        ],
    }


def redact_preview(text: str) -> str:
    """Убирает секреты из строки перед записью в отчёт."""
    result = text
    for rule in RULES:
        result = rule.regex.sub("[REDACTED]", result)
    return result
