"""Лёгкий статический анализ опасных конструкций (эвристики, не замена Semgrep)."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable

from .config import severity_at_or_above
from .secrets import redact_preview
from .triage import Triage
from .util import GostError, ensure_within, iter_files, read_text, relative

LANG_BY_SUFFIX = {
    ".py": "python",
    ".pyw": "python",
    ".js": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".ts": "javascript",
    ".tsx": "javascript",
    ".jsx": "javascript",
    ".ps1": "powershell",
    ".psm1": "powershell",
    ".sh": "shell",
    ".bash": "shell",
    ".zsh": "shell",
    ".go": "go",
    ".java": "java",
    ".php": "php",
    ".rb": "ruby",
    ".cs": "csharp",
}


@dataclass(frozen=True)
class Rule:
    id: str
    severity: str
    languages: tuple[str, ...]
    regex: re.Pattern[str]
    message: str


RULES: tuple[Rule, ...] = (
    Rule("py-eval", "high", ("python",), re.compile(r"\beval\s*\("), "eval выполняет произвольный код"),
    Rule("py-exec", "high", ("python",), re.compile(r"\bexec\s*\("), "exec выполняет произвольный код"),
    Rule(
        "py-pickle",
        "high",
        ("python",),
        re.compile(r"\bpickle\.loads?\s*\("),
        "pickle небезопасен для недоверенных данных",
    ),
    Rule(
        "py-yaml-load",
        "high",
        ("python",),
        re.compile(r"\byaml\.load\s*\((?![^)]*SafeLoader)"),
        "yaml.load без SafeLoader",
    ),
    Rule(
        "py-shell-true",
        "high",
        ("python",),
        re.compile(r"\bshell\s*=\s*True\b"),
        "subprocess с включённым shell подвержен инъекции команд",
    ),
    Rule("py-os-system", "high", ("python",), re.compile(r"\bos\.system\s*\("), "os.system подвержен инъекции команд"),
    Rule(
        "py-verify-false",
        "high",
        ("python",),
        re.compile(r"\bverify\s*=\s*False\b"),
        "Отключена проверка TLS-сертификата",
    ),
    Rule(
        "py-md5-sha1",
        "medium",
        ("python",),
        re.compile(r"\bhashlib\.(?:md5|sha1)\s*\("),
        "MD5/SHA-1 не подходят для защиты целостности и паролей",
    ),
    Rule(
        "py-mktemp",
        "medium",
        ("python",),
        re.compile(r"\btempfile\.mktemp\s*\("),
        "tempfile.mktemp подвержен гонке (TOCTOU)",
    ),
    Rule(
        "py-debug-true",
        "medium",
        ("python",),
        re.compile(r"\.run\s*\([^)]*debug\s*=\s*True"),
        "Отладочный режим в production",
    ),
    Rule(
        "py-sql-fstring",
        "high",
        ("python",),
        re.compile(r"\bexecute\s*\(\s*f[\"']"),
        "SQL-запрос собирается f-строкой (риск инъекции)",
    ),
    Rule("js-eval", "high", ("javascript",), re.compile(r"\beval\s*\("), "eval выполняет произвольный код"),
    Rule(
        "js-new-function",
        "high",
        ("javascript",),
        re.compile(r"\bnew\s+Function\s*\("),
        "new Function выполняет произвольный код",
    ),
    Rule(
        "js-child-exec",
        "high",
        ("javascript",),
        re.compile(r"\bchild_process\.exec" r"(?:Sync)?\s*\("),
        "child_process.exec подвержен инъекции команд",
    ),
    Rule(
        "js-innerhtml",
        "medium",
        ("javascript",),
        re.compile(r"\.innerHTML\s*="),
        "innerHTML может привести к XSS; используйте textContent",
    ),
    Rule(
        "js-dangerously-set-innerhtml",
        "medium",
        ("javascript",),
        re.compile(r"dangerouslySetInnerHTML"),
        "Вставка HTML без экранирования (XSS)",
    ),
    Rule(
        "js-tls-verify-off",
        "high",
        ("javascript",),
        re.compile(r"rejectUnauthorized\s*:\s*false"),
        "Отключена проверка TLS-сертификата",
    ),
    Rule(
        "js-document-write",
        "medium",
        ("javascript",),
        re.compile(r"document\.write\s*\("),
        "document.write может привести к XSS",
    ),
    Rule(
        "ps-invoke-expression",
        "high",
        ("powershell",),
        re.compile(r"\bInvoke-Expression\b|\biex\b", re.IGNORECASE),
        "Invoke-Expression выполняет произвольный код",
    ),
    Rule(
        "ps-execution-policy-bypass",
        "high",
        ("powershell",),
        re.compile(r"-ExecutionPolicy\s+(?:Bypass|Unrestricted)", re.IGNORECASE),
        "Обход политики выполнения PowerShell",
    ),
    Rule(
        "ps-download-exec",
        "high",
        ("powershell",),
        re.compile(
            r"(?:Invoke-WebRequest|iwr|curl|wget)[^\n|]*\|\s*(?:iex|Invoke-Expression)",
            re.IGNORECASE,
        ),
        "Скачивание и исполнение кода без проверки",
    ),
    Rule(
        "sh-curl-pipe",
        "high",
        ("shell",),
        re.compile(r"(?:curl|wget)[^|\n]*\|\s*(?:sh|bash|zsh)\b"),
        "curl | sh исполняет непроверенный код",
    ),
    Rule(
        "sh-chmod-777",
        "low",
        ("shell",),
        re.compile(r"chmod\s+777\b"),
        "Права 777 избыточны",
    ),
)


@dataclass
class SastFinding:
    rule: str
    severity: str
    path: str
    line: int
    message: str
    preview: str
    verdict: str = "untriaged"
    reason: str = ""
    owner: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule": self.rule,
            "severity": self.severity,
            "path": self.path,
            "line": self.line,
            "message": self.message,
            "preview": self.preview,
            "verdict": self.verdict,
            "reason": self.reason,
            "owner": self.owner,
        }


EXTERNAL_SEVERITY = {
    "bandit": {"low": "low", "medium": "medium", "high": "high"},
    "semgrep": {"info": "low", "warning": "medium", "error": "high"},
}


def _bandit_findings(data: dict, fallback: str, warnings: list[str]) -> list[SastFinding]:
    findings: list[SastFinding] = []
    mapping = EXTERNAL_SEVERITY["bandit"]
    for item in data.get("results") or []:
        if not isinstance(item, dict):
            continue
        test_id = str(item.get("test_id") or "unknown")
        severity = mapping.get(str(item.get("issue_severity", "")).lower(), "medium")
        findings.append(
            SastFinding(
                f"bandit:{test_id}",
                severity,
                str(item.get("filename") or fallback),
                int(item.get("line_number") or 0),
                str(item.get("issue_text") or "срабатывание Bandit"),
                redact_preview(str(item.get("code") or "").strip())[:240],
            )
        )
    if not data.get("results"):
        warnings.append(f"bandit: в отчёте {fallback} нет срабатываний")
    return findings


def _semgrep_findings(data: dict, fallback: str, warnings: list[str]) -> list[SastFinding]:
    findings: list[SastFinding] = []
    mapping = EXTERNAL_SEVERITY["semgrep"]
    for item in data.get("results") or []:
        if not isinstance(item, dict):
            continue
        extra = item.get("extra") or {}
        severity = mapping.get(str(extra.get("severity", "")).lower(), "medium")
        start = item.get("start") or {}
        findings.append(
            SastFinding(
                f"semgrep:{item.get('check_id') or 'unknown'}",
                severity,
                str(item.get("path") or fallback),
                int(start.get("line") or 0),
                str(extra.get("message") or "срабатывание Semgrep"),
                redact_preview(str(extra.get("lines") or "").strip())[:240],
            )
        )
    if not data.get("results"):
        warnings.append(f"semgrep: в отчёте {fallback} нет срабатываний")
    return findings


def load_external(root: Path, cfg: dict) -> tuple[list[SastFinding], list[str], list[str], list[str]]:
    """Читает отчёты внешних анализаторов (Bandit, Semgrep) без запуска команд.

    Команды не выполняются: отчёт должен быть создан разработчиком или CI.
    Так шлюз остаётся детерминированным и не исполняет данные из конфигурации.
    """
    settings = cfg.get("sast", {})
    entries = settings.get("external") or []
    findings: list[SastFinding] = []
    warnings: list[str] = []
    tools: list[str] = []
    files: list[str] = []
    for entry in entries:
        if not isinstance(entry, dict):
            warnings.append("sast.external: элемент должен быть объектом {tool, path}")
            continue
        tool = str(entry.get("tool", "")).strip().lower()
        rel = str(entry.get("path", "")).strip()
        if tool not in EXTERNAL_SEVERITY:
            warnings.append(f"sast.external: неизвестный инструмент {tool!r}")
            continue
        if not rel:
            warnings.append(f"sast.external: для {tool} не указан путь отчёта")
            continue
        try:
            path = ensure_within(root, root / rel)
        except GostError:
            warnings.append(f"sast.external: путь {rel} выходит за корень проекта")
            continue
        tools.append(tool)
        files.append(rel)
        if not path.is_file():
            warnings.append(f"sast.external: отчёт {rel} не найден")
            continue
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            warnings.append(f"sast.external: не удалось прочитать {rel}: {exc}")
            continue
        if not isinstance(data, dict):
            warnings.append(f"sast.external: {rel} должен содержать JSON-объект")
            continue
        if tool == "bandit":
            findings.extend(_bandit_findings(data, rel, warnings))
        else:
            findings.extend(_semgrep_findings(data, rel, warnings))
    return findings, warnings, tools, files


def _triage_finding(finding: SastFinding, triage: Triage, path_hint: str) -> list[dict[str, Any]]:
    entry, expired_entries = triage.sast(finding.rule, finding.path, finding.line)
    expired = [{"kind": "sast", **item.to_dict(), "path_found": path_hint} for item in expired_entries]
    if entry is not None:
        finding.verdict = entry.verdict
        finding.reason = entry.reason
        finding.owner = entry.owner
    return expired


def scan_text(text: str, path: str, suffix: str, triage: Triage) -> tuple[list[SastFinding], list[dict[str, Any]]]:
    language = LANG_BY_SUFFIX.get(suffix.lower())
    if not language:
        return [], []
    findings: list[SastFinding] = []
    expired: list[dict[str, Any]] = []
    for number, line in enumerate(text.splitlines(), 1):
        if len(line) > 4000:
            line = line[:4000]
        for rule in RULES:
            if language not in rule.languages:
                continue
            if not rule.regex.search(line):
                continue
            finding = SastFinding(
                rule.id,
                rule.severity,
                path,
                number,
                rule.message,
                redact_preview(line.strip())[:240],
            )
            expired.extend(_triage_finding(finding, triage, path))
            if finding.verdict != "false_positive":
                findings.append(finding)
    return findings, expired


def scan(root: Path, cfg: dict, triage: Triage, paths: Iterable[Path] | None = None) -> dict[str, Any]:
    settings = cfg.get("sast", {})
    if not settings.get("enabled", True):
        return {"enabled": False, "findings": [], "expired": [], "scanned": 0}
    findings: list[SastFinding] = []
    expired: list[dict[str, Any]] = []
    scanned = 0
    errors: list[str] = []
    candidates = paths if paths is not None else iter_files(
        root,
        exclude_dirs=cfg.get("excludeDirs", []),
        exclude_globs=cfg.get("excludeGlobs", []),
    )
    for path in candidates:
        suffix = path.suffix.lower()
        if suffix not in LANG_BY_SUFFIX:
            continue
        try:
            text = read_text(path, 2_000_000)
            if text is None:
                continue
            scanned += 1
            found, stale = scan_text(text, relative(root, path), suffix, triage)
            findings.extend(found)
            expired.extend(stale)
        except OSError as exc:
            errors.append(f"{relative(root, path)}: {exc}")
    external, external_warnings, tools, files = load_external(root, cfg)
    for finding in external:
        expired.extend(_triage_finding(finding, triage, finding.path))
        if finding.verdict != "false_positive":
            findings.append(finding)
    threshold = str(settings.get("failOn", "high"))
    return {
        "enabled": True,
        "findings": [f.to_dict() for f in findings],
        "expired": expired,
        "scanned": scanned,
        "errors": errors,
        "external": {
            "tools": sorted(set(tools)),
            "files": files,
            "count": len(external),
            "warnings": external_warnings,
        },
        "blocking": [
            f.to_dict()
            for f in findings
            if f.verdict == "confirmed"
            or (f.verdict == "untriaged" and severity_at_or_above(f.severity, threshold))
        ],
    }
