"""Шлюз: проверки, оценка свидетельств, отчёт и решение по выпуску."""

from __future__ import annotations

import json
import os
import platform
import re
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

from . import __version__
from . import deps as deps_mod
from . import sast as sast_mod
from . import sbom as sbom_mod
from . import secrets as secrets_mod
from . import source as source_mod
from .config import load_config, profile as profile_of, required_artifacts, severity_at_or_above
from .model import Model, empty_manifest, process_of
from .triage import Triage
from .util import (
    GostError,
    atomic_write_text,
    ensure_within,
    read_text,
    relative,
    safe_version,
    sha256_file,
    sha256_text,
    truncate,
    utc_now,
    write_json,
)

PLACEHOLDERS = ("{{", "}}", "[ЗАПОЛНИТЬ]", "TODO:", "TBD")
SECURITY_HEADINGS = (
    "область действия",
    "роли",
    "профили",
    "шлюзы",
    "секреты",
    "зависимости",
    "уязвимости",
    "релиз",
)

TECHNICAL_ARTIFACTS = {
    "5.4.3.3",
    "5.9.3.2",
    "5.10.3.2",
    "5.10.3.3",
    "5.10.3.4",
    "5.12.3.2",
    "5.13.3.4",
    "5.13.3.5",
    "5.13.3.6",
    "5.14.3.3",
    "5.16.3.2",
    "5.16.3.4",
    "5.17.3.4",
    "5.17.3.5",
    "5.18.3.2",
    "5.18.3.3",
    "5.20.3.2",
    "5.20.3.4",
}


def _md(value: Any) -> str:
    return str(value).replace("|", "\\|").replace("\n", " ")


def _placeholder(text: str) -> bool:
    upper = text.upper()
    return any(marker in upper for marker in PLACEHOLDERS)


def check_artifacts(root: Path, cfg: dict) -> dict[str, Any]:
    checks: list[dict[str, Any]] = []
    blockers: list[str] = []
    for relative_path in required_artifacts(cfg):
        path = root / relative_path
        item = {"path": relative_path, "ok": False, "note": ""}
        if not path.is_file():
            item["note"] = "файл не найден"
            blockers.append(f"Обязательный артефакт отсутствует: {relative_path}")
        else:
            text = read_text(path, 2_000_000) or ""
            if not text.strip():
                item["note"] = "файл пуст"
                blockers.append(f"Обязательный артефакт пуст: {relative_path}")
            elif _placeholder(text):
                item["note"] = "остались шаблонные заглушки"
                blockers.append(f"В артефакте остались заглушки: {relative_path}")
            else:
                item["ok"] = True
                item["note"] = "заполнен"
                item["sha256"] = sha256_file(path)
        checks.append(item)

    security = root / "SECURITY.md"
    headings: list[str] = []
    if security.is_file():
        text = (read_text(security, 2_000_000) or "").lower()
        headings = [heading for heading in SECURITY_HEADINGS if heading in text]
        missing = [heading for heading in SECURITY_HEADINGS if heading not in text]
        if missing:
            blockers.append(
                "SECURITY.md: отсутствуют обязательные разделы: " + ", ".join(missing)
            )
    else:
        blockers.append("SECURITY.md отсутствует в корне проекта")
    return {
        "checks": checks,
        "headings": headings,
        "ok": not blockers,
        "blockers": blockers,
    }


def run_tests(root: Path, cfg: dict) -> dict[str, Any]:
    command = cfg.get("tests", {}).get("command") or []
    required = bool(cfg.get("tests", {}).get("required", False))
    if not command:
        return {
            "ran": False,
            "ok": None,
            "required": required,
            "note": "команда тестирования не настроена",
            "output": "",
        }
    timeout = int(cfg.get("tests", {}).get("timeoutSeconds", 300))
    started = time.monotonic()
    try:
        result = subprocess.run(
            command,
            cwd=str(root),
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        output = secrets_mod.redact_preview((result.stdout or "") + (result.stderr or ""))
        return {
            "ran": True,
            "ok": result.returncode == 0,
            "required": required,
            "exit_code": result.returncode,
            "duration_s": round(time.monotonic() - started, 1),
            "command": command,
            "output": truncate(output, 5000),
            "note": "тесты пройдены" if result.returncode == 0 else "тесты завершились с ошибкой",
        }
    except subprocess.TimeoutExpired:
        return {
            "ran": True,
            "ok": False,
            "required": required,
            "exit_code": None,
            "command": command,
            "output": "",
            "note": f"таймаут {timeout} с",
        }
    except OSError as exc:
        return {
            "ran": True,
            "ok": False,
            "required": required,
            "exit_code": None,
            "command": command,
            "output": "",
            "note": f"не удалось запустить: {exc}",
        }


def _organizational(root: Path, cfg: dict) -> dict[str, Any]:
    items: list[dict[str, Any]] = []
    states: dict[str, str] = {}
    for artifact, ref in sorted((cfg.get("organizational") or {}).items()):
        path_part, _, anchor = str(ref).partition("#")
        path = (root / path_part).resolve()
        item: dict[str, Any] = {"artifact": artifact, "ref": ref, "state": "N", "note": ""}
        if root.resolve() not in path.parents and path != root.resolve():
            item["note"] = "путь вне проекта"
        elif not path.is_file():
            item["note"] = f"документ {path_part} не найден"
        else:
            text = read_text(path, 2_000_000) or ""
            if anchor and anchor not in _anchors(text):
                item["note"] = f"в документе нет раздела #{anchor}"
            else:
                item.update(state="P", sha256=sha256_file(path), note=f"документ {ref}")
        states[artifact] = item["state"]
        items.append(item)
    return {"items": items, "states": states}


def _anchors(text: str) -> set[str]:
    result: set[str] = set()
    in_code = False
    for line in text.splitlines():
        if line.lstrip().startswith("```"):
            in_code = not in_code
            continue
        if in_code:
            continue
        match = re.match(r"^\s{0,3}#{1,6}\s+(.+?)\s*#*\s*$", line)
        if match:
            title = match.group(1)
            title = re.sub(r"\[([^\]]*)\]\([^)]*\)", r"\1", title)
            title = title.replace("`", "").replace("*", "").strip().lower()
            title = re.sub(r"[^\w\- ]", "", title)
            result.add(title.replace(" ", "-"))
        for value in re.findall(r"""(?:id|name)\s*=\s*["']([^"']+)["']""", line):
            result.add(value)
    return result


def _manifest(
    root: Path,
    cfg: dict,
    model: Model,
    artifacts_check: dict,
    secrets_result: dict,
    sast_result: dict,
    deps_result: dict,
    tests_result: dict,
    sbom_result: dict,
    source_result: dict,
    org: dict,
    release_version: str,
) -> dict[str, Any]:
    manifest = empty_manifest(str(cfg.get("project", {}).get("name") or root.name))
    states: dict[str, dict[str, Any]] = {aid: {"state": "N"} for aid in model.artifact}
    notes: dict[str, str] = {}

    def set_state(artifact: str, state: str, note: str, ref: str = "") -> None:
        if artifact not in model.artifact:
            return
        entry: dict[str, Any] = {"state": state, "note": note}
        if ref:
            entry["ref"] = ref
        states[artifact] = entry
        notes[artifact] = note

    required = set(required_artifacts(cfg))
    for item in artifacts_check["checks"]:
        if item["path"] == "docs/security/SECURITY-REQUIREMENTS.md":
            set_state("5.3.3.2", "P" if item["ok"] else "N", item["note"], item["path"])
        elif item["path"] == "docs/security/ARCHITECTURE.md":
            set_state("5.6.3.2", "P" if item["ok"] else "N", item["note"], item["path"])
        elif item["path"] == "docs/security/THREAT-MODEL.md":
            set_state("5.7.3.1", "P" if item["ok"] else "N", item["note"], item["path"])
        elif item["path"] == "docs/security/CODE-REVIEW.md":
            set_state("5.9.3.2", "P" if item["ok"] else "N", item["note"], item["path"])
        elif item["path"] == "docs/security/TEST-REPORT.md":
            set_state("5.18.3.2", "P" if item["ok"] else "N", item["note"], item["path"])

    security = root / "SECURITY.md"
    if security.is_file():
        text = (read_text(security, 2_000_000) or "").lower()
        has_rules = "правила кодирования" in text or "безопасное кодирование" in text
        set_state("5.8.3.1", "P" if has_rules else "N", "SECURITY.md", "SECURITY.md")
        has_secrets = "секреты" in text
        set_state("5.15.3.1", "P" if has_secrets else "N", "SECURITY.md", "SECURITY.md")
        set_state("5.15.3.2", "P" if has_secrets else "N", "SECURITY.md", "SECURITY.md")

    if source_result.get("available"):
        set_state(
            "5.4.3.3",
            source_result.get("state_5_4_3_3", "N"),
            source_result.get("note", ""),
            "source/integrity.json",
        )
        set_state(
            "5.14.3.3",
            source_result.get("state_5_14_3_3", "N"),
            source_result.get("note", ""),
            "source/integrity.json",
        )
    else:
        set_state("5.4.3.3", "N", source_result.get("note", "нет git"))
        set_state("5.14.3.3", "N", source_result.get("note", "нет git"))

    if sast_result.get("enabled"):
        external = sast_result.get("external") or {}
        tools = ", ".join(external.get("tools") or []) or "только встроенные правила"
        set_state(
            "5.10.3.2",
            "P",
            f"проанализировано файлов: {sast_result.get('scanned', 0)}; инструменты: {tools}",
        )
        set_state("5.10.3.3", "P", "правила и порог зафиксированы в отчёте")
        set_state(
            "5.10.3.4",
            "F" if sast_result.get("blocking") else "P",
            f"блокирующих срабатываний: {len(sast_result.get('blocking', []))}",
            "sast.json",
        )
    else:
        for artifact in ("5.10.3.2", "5.10.3.3", "5.10.3.4"):
            set_state(artifact, "N", "SAST отключён")

    if deps_result.get("enabled"):
        set_state(
            "5.16.3.2",
            "P" if sbom_result.get("enabled") else "N",
            f"компонентов в SBOM: {sbom_result.get('components', 0)}",
            sbom_result.get("path", ""),
        )
        set_state(
            "5.16.3.4",
            "F" if deps_result.get("blocking") else "P",
            f"блокирующих проблем: {len(deps_result.get('blocking', []))}",
            "deps.json",
        )
        set_state(
            "5.17.3.4",
            "F" if any(i.get("kind") == "unpinned-action" for i in deps_result.get("blocking", [])) else "P",
            "контроль предсобранных действий CI",
            "deps.json",
        )
    else:
        for artifact in ("5.16.3.2", "5.16.3.4", "5.17.3.4"):
            set_state(artifact, "N", "композиционный анализ отключён")

    set_state("5.17.3.5", "N", "антивирусная проверка не выполнялась")
    set_state("5.12.3.2", "P", "сведения о среде выполнения зафиксированы", "environment.json")

    if tests_result.get("ran"):
        set_state(
            "5.18.3.2",
            "P" if tests_result.get("ok") else "F",
            tests_result.get("note", ""),
            "tests.json",
        )
        set_state("5.18.3.3", "P", "журнал запуска тестов", "tests.json")
    else:
        set_state("5.18.3.2", "N", tests_result.get("note", "тесты не запускались"))
        set_state("5.18.3.3", "N", tests_result.get("note", "тесты не запускались"))

    set_state("5.13.3.4", "N", "сборка в этом запуске не выполнялась")
    set_state("5.13.3.5", "N", "проверка хранилища выполняется в CI")
    set_state("5.13.3.6", "N", "повторяемость сборки в этом запуске не проверялась")

    blocking = (
        len(secrets_result.get("blocking", []))
        + len(sast_result.get("blocking", []))
        + len(deps_result.get("blocking", []))
        + (1 if tests_result.get("ran") and not tests_result.get("ok") else 0)
    )
    if sast_result.get("enabled") or deps_result.get("enabled") or tests_result.get("ran"):
        set_state(
            "5.20.3.2",
            "F" if blocking else "P",
            f"блокирующих неустранённых проблем: {blocking}",
            "unresolved.json",
        )
    else:
        set_state("5.20.3.2", "N", "анализ не выполнялся")

    if sbom_result.get("enabled") and sbom_result.get("path"):
        set_state("5.20.3.4", "P", "SBOM и SHA256SUMS сформированы", sbom_result.get("path"))
    else:
        set_state("5.20.3.4", "N", "SBOM не сформирован")

    for artifact, state in org.get("states", {}).items():
        set_state(artifact, state, "организационный документ")

    if release_version:
        set_state("5.21.3.2", "P", f"выпуск {release_version}", f"releases/{release_version}.md")

    manifest["artifacts"] = states
    manifest["scope"]["exclude"] = cfg.get("scope", {}).get("exclude", [])
    manifest["source"] = {
        "generator": f"gost-gate {__version__}",
        "generated": utc_now(),
        "profile": profile_of(cfg),
        "commit": source_result.get("head", ""),
        "notes": notes,
    }
    return manifest


def _write_states(report_dir: Path, manifest: dict[str, Any]) -> None:
    states_dir = report_dir / "states"
    states_dir.mkdir(parents=True, exist_ok=True)
    for artifact, value in manifest.get("artifacts", {}).items():
        if value.get("state") == "N":
            continue
        write_json(states_dir / f"{artifact}.json", {"artifact": artifact, **value})


def _environment() -> dict[str, Any]:
    return {
        "python": sys.version.split()[0],
        "implementation": platform.python_implementation(),
        "platform": platform.platform(),
        "machine": platform.machine(),
        "cwd": os.getcwd(),
        "generated": utc_now(),
    }


def _write_release(
    root: Path,
    cfg: dict,
    version: str,
    result: dict[str, Any],
    manifest: dict[str, Any],
    sbom_result: dict[str, Any],
) -> dict[str, Any]:
    version = safe_version(version)
    releases = ensure_within(root, root / "docs/security/releases")
    releases.mkdir(parents=True, exist_ok=True)
    target = ensure_within(root, releases / f"{version}.md")
    accepted = [
        item
        for key in ("secrets", "sast", "deps")
        for item in result.get(key, {}).get("findings", []) + result.get(key, {}).get("issues", [])
        if item.get("verdict") == "accepted"
    ]
    lines = [
        f"# Запись о выпуске {version}",
        "",
        f"- Дата: {utc_now()}",
        f"- Проект: {cfg.get('project', {}).get('name', '')}",
        f"- Профиль: {profile_of(cfg)}",
        f"- Коммит: {manifest.get('source', {}).get('commit') or '—'}",
        f"- Итог технического шлюза: {'PASS' if result.get('ok') else 'FAIL'}",
        f"- Отчёт: `{result.get('report_paths', {}).get('markdown', '')}`",
        f"- SBOM: `{sbom_result.get('path', '')}` (SHA-256: `{sbom_result.get('sha256', '')}`)",
        "",
        "## Остаточные риски",
        "",
    ]
    if accepted:
        lines.append("| Объект | Вердикт | Обоснование | Владелец |")
        lines.append("|---|---|---|---|")
        for item in accepted:
            name = item.get("rule") or item.get("package") or item.get("kind") or "—"
            lines.append(
                f"| {_md(name)} | {_md(item.get('verdict', ''))} | {_md(item.get('reason', ''))} | {_md(item.get('owner', ''))} |"
            )
    else:
        lines.append("Принятых остаточных рисков нет.")
    lines.extend(
        [
            "",
            "## Целостность",
            "",
            "- SHA-256 отчёта и всех файлов отчёта: см. `index.json` рядом с отчётом",
            f"- SHA-256 манифеста: `{result.get('manifest_sha256', '')}`",
            "- Контрольные суммы исходников и документов: `docs/security/SHA256SUMS`",
            "",
            "Подпись релиза выполняется доверенным ключом владельца проекта;",
            "факт подписи и отпечаток ключа фиксируются в системе выпуска.",
            "",
        ]
    )
    atomic_write_text(target, "\n".join(lines))
    index = ensure_within(root, root / "docs/security/RELEASE-RECORD.md")
    if not index.exists():
        atomic_write_text(
            index,
            "# Записи о выпусках\n\n"
            "| Версия | Дата | Коммит | Итог шлюза | Запись |\n"
            "|---|---|---|---|---|\n",
        )
    text = index.read_text(encoding="utf-8")
    if f"](releases/{version}.md)" not in text:
        text += (
            f"| {version} | {utc_now()[:10]} | `{manifest.get('source', {}).get('commit') or '—'}` | "
            f"{'PASS' if result.get('ok') else 'FAIL'} | [открыть](releases/{version}.md) |\n"
        )
        atomic_write_text(index, text)
    return {
        "path": relative(root, target),
        "sha256": sha256_file(target),
        "index": relative(root, index),
        "accepted": len(accepted),
    }


def _render_markdown(
    root: Path,
    cfg: dict,
    result: dict[str, Any],
    manifest: dict[str, Any],
    evidence: Any,
    artifacts_check: dict,
    org: dict,
) -> str:
    lines: list[str] = []
    add = lines.append
    project = cfg.get("project", {})
    add(f"# Шлюз ГОСТ Р 56939-2024: {project.get('name') or root.name}")
    add("")
    add(f"- Дата: {result['generated']}")
    add(f"- Профиль: {profile_of(cfg)}")
    add(f"- Версия: {project.get('version', '')}")
    add(f"- Модель: {result['model']['version']} ({result['model']['processes']} процессов, "
        f"{result['model']['requirements']} требований, {result['model']['artifacts']} артефактов)")
    add(f"- Коммит: `{result['source'].get('head') or '—'}`")
    add(f"- **Технический шлюз: {'PASS' if result['ok'] else 'FAIL'}**")
    add(f"- **Полнота свидетельств: {evidence.overall}** ({evidence.presented} из {evidence.total} артефактов)")
    add("")
    add("> Это проверка технических мер и полноты свидетельств, а не оценка соответствия стандарту.")
    add("> Методика оценки соответствия — предмет отдельного национального стандарта (п. 4.4 ГОСТ Р 56939-2024).")
    add("")
    add("## 1. Проверки")
    add("")
    add("| Проверка | Итог | Детали |")
    add("|---|---|---|")
    add(f"| Обязательные артефакты | {'PASS' if artifacts_check['ok'] else 'FAIL'} | "
        f"{sum(1 for c in artifacts_check['checks'] if c['ok'])} из {len(artifacts_check['checks'])} |")
    add(f"| Секреты | {'PASS' if not result['secrets'].get('blocking') else 'FAIL'} | "
        f"найдено {len(result['secrets'].get('findings', []))}, подавлено {len(result['secrets'].get('suppressed', []))} |")
    add(f"| SAST | {'PASS' if not result['sast'].get('blocking') else 'FAIL'} | "
        f"срабатываний {len(result['sast'].get('findings', []))}, файлов {result['sast'].get('scanned', 0)} |")
    add(f"| Зависимости | {'PASS' if not result['deps'].get('blocking') else 'FAIL'} | "
        f"компонентов {len(result['deps'].get('components', []))}, проблем {len(result['deps'].get('issues', []))} |")
    add(f"| Тесты | {'PASS' if result['tests'].get('ok') else ('FAIL' if result['tests'].get('ran') else 'N/A')} | "
        f"{_md(result['tests'].get('note', ''))} |")
    add(f"| SBOM | {'PASS' if result['sbom'].get('enabled') and not result['sbom'].get('errors') else 'FAIL'} | "
        f"компонентов {result['sbom'].get('components', 0)}, спецификация {result['sbom'].get('specVersion', '')} |")
    add(f"| Целостность кода | {result['source'].get('state_5_14_3_3', 'N')} | "
        f"{_md(result['source'].get('note', ''))} |")
    add("")
    if result["blockers"]:
        add("### Блокеры")
        add("")
        for blocker in result["blockers"]:
            add(f"- {blocker}")
        add("")
    if result["warnings"]:
        add("### Предупреждения")
        add("")
        for warning in result["warnings"]:
            add(f"- {warning}")
        add("")

    add("## 2. Полнота свидетельств по процессам")
    add("")
    add("| Процесс | Статус | Подтверждено | Не хватает | Опровергнуто |")
    add("|---|---|---|---|---|")
    for proc in evidence.processes:
        title = proc.title if len(proc.title) <= 70 else proc.title[:67] + "…"
        add(
            f"| {proc.id} {_md(title)} | {proc.status} | {', '.join(proc.confirmed) or '—'} | "
            f"{', '.join(proc.missing) or '—'} | {', '.join(proc.refuted) or '—'} |"
        )
    add("")
    add("Неоценённые артефакты считаются непредъявленными (N); это не означает нарушение, "
        "а показывает, какие свидетельства нужно собрать для аудита.")
    add("")

    add("## 3. Технические артефакты")
    add("")
    add("| Артефакт | Содержание | Состояние | Доказательство |")
    add("|---|---|---|---|")
    for artifact in sorted(TECHNICAL_ARTIFACTS):
        value = manifest["artifacts"].get(artifact, {"state": "N"})
        label = evidence_label(result["model"], artifact)
        add(f"| {artifact} | {_md(label)} | {value.get('state', 'N')} | {_md(value.get('ref', '—'))} |")
    add("")

    if org["items"]:
        add("## 4. Организационные артефакты")
        add("")
        add("| Артефакт | Документ | Состояние | Примечание |")
        add("|---|---|---|---|")
        for item in org["items"]:
            add(f"| {item['artifact']} | {_md(item['ref'])} | {item['state']} | {_md(item['note'])} |")
        add("")

    add("## 5. Находки")
    add("")
    add("### Секреты")
    add("")
    history = result["secrets"].get("history") or {}
    if history.get("enabled"):
        add(
            f"История git: добавленных строк {history.get('scanned', 0)}, "
            f"коммитов со срабатываниями {history.get('commits', 0)}."
        )
        add("")
    elif history:
        add(f"История git: {_md(str(history.get('note', 'не проверена')))}.")
        add("")
    if result["secrets"].get("findings"):
        add("| Правило | Серьёзность | Файл:строка | Вердикт | Фрагмент |")
        add("|---|---|---|---|---|")
        for finding in result["secrets"]["findings"]:
            add(
                f"| {finding['rule']} | {finding['severity']} | `{finding['path']}:{finding['line']}` | "
                f"{finding['verdict']} | `{_md(finding['preview'])}` |"
            )
    else:
        add("Секретов не найдено.")
    add("")
    add("### Статический анализ")
    add("")
    external = result["sast"].get("external") or {}
    if external.get("tools"):
        add(f"Внешние отчёты: {', '.join(external['tools'])}.")
        add("")
    if result["sast"].get("findings"):
        add("| Правило | Серьёзность | Файл:строка | Вердикт | Описание |")
        add("|---|---|---|---|---|")
        for finding in result["sast"]["findings"]:
            add(
                f"| {finding['rule']} | {finding['severity']} | `{finding['path']}:{finding['line']}` | "
                f"{finding['verdict']} | {_md(finding['message'])} |"
            )
    else:
        add("Срабатываний нет.")
    add("")
    add("### Зависимости")
    add("")
    if result["deps"].get("issues"):
        add("| Вид | Серьёзность | Объект | Вердикт | Описание |")
        add("|---|---|---|---|---|")
        for issue in result["deps"]["issues"]:
            add(
                f"| {issue['kind']} | {issue['severity']} | `{_md(issue.get('package', ''))}` | "
                f"{issue['verdict']} | {_md(issue['message'])} |"
            )
    else:
        add("Проблем не найдено.")
    add("")

    add("## 6. Артефакты и контрольные суммы")
    add("")
    hashes = result.get("hashes") or {}
    if isinstance(hashes, dict) and hashes.get("path"):
        add(f"- Файл: `{_md(hashes.get('path', ''))}`")
        add(f"- Файлов в перечне: {hashes.get('files', 0)}")
        add(f"- SHA-256 перечня: `{hashes.get('sha256', '')}`")
    else:
        add("Перечень контрольных сумм не сформирован.")
    add("")
    add("## 7. Ограничения")
    add("")
    add("- Встроенные SAST/secret-правила — эвристики; для полного покрытия подключите Semgrep, Bandit, CodeQL, Gitleaks и DAST.")
    add("- Отчёты Bandit и Semgrep импортируются через `sast.external`, команды из конфигурации не выполняются.")
    add("- Секреты ищутся в рабочем дереве и в истории git; найденный секрет считается скомпрометированным и требует смены.")
    add("- Онлайн-аудит зависимостей выключен по умолчанию и не передаёт код во внешние сервисы.")
    add("- Отсутствие организационных документов не блокирует технический выпуск, но снижает полноту свидетельств.")
    add("- Отчёт не содержит полных значений секретов; фрагменты усечены и замаскированы.")
    add("")
    return "\n".join(lines)


def evidence_label(model_stats: dict, artifact: str) -> str:
    return model_stats.get("labels", {}).get(artifact, "")


def run(
    root: Path,
    profile: str | None = None,
    session: str | None = None,
    release: str | None = None,
    run_tests_flag: bool = False,
    online: bool = False,
    strict: bool = False,
) -> dict[str, Any]:
    root = root.resolve()
    cfg = load_config(root)
    if profile:
        cfg["project"]["profile"] = profile.upper()
    if online:
        cfg["deps"]["online"] = True
    profile_name = profile_of(cfg)

    model = Model.load(root)
    stats = model.stats()
    triage_path = root / str(cfg.get("triage", ".gost/triage.json"))
    triage = Triage.load(triage_path)

    artifacts_check = check_artifacts(root, cfg)
    secrets_result = secrets_mod.scan(root, cfg, triage)
    sast_result = sast_mod.scan(root, cfg, triage)
    deps_result = deps_mod.scan(root, cfg, triage)
    tests_result = run_tests(root, cfg) if run_tests_flag else {
        "ran": False,
        "ok": None,
        "required": bool(cfg.get("tests", {}).get("required", False)),
        "note": "тесты не запускались (--run-tests не указан)",
        "output": "",
    }
    sbom_result = sbom_mod.write(root, cfg, deps_result.get("components", []))
    sbom_errors = []
    if sbom_result.get("enabled") and cfg.get("sbom", {}).get("require", True):
        try:
            sbom_data = json.loads((root / sbom_result["path"]).read_text(encoding="utf-8"))
            sbom_errors = sbom_mod.validate(sbom_data)
        except (OSError, ValueError) as exc:
            sbom_errors = [f"не удалось прочитать SBOM: {exc}"]
    sbom_result["errors"] = sbom_errors
    # Предварительный перечень контрольных сумм: нужен, чтобы свидетельства
    # «подтверждение хранения результатов сборки» опирались на существующий файл.
    # Итоговый перечень пересчитывается после записи релиза.
    sbom_mod.write_hashes(root, cfg)
    source_result = source_mod.collect(root, cfg)
    org = _organizational(root, cfg)

    blockers: list[str] = []
    warnings: list[str] = []
    blockers.extend(artifacts_check["blockers"])
    if secrets_result.get("blocking"):
        blockers.append(f"Найдены секреты: {len(secrets_result['blocking'])} (см. отчёт)")
    if sast_result.get("blocking"):
        blockers.append(f"SAST: блокирующих срабатываний {len(sast_result['blocking'])}")
    if deps_result.get("blocking"):
        blockers.append(f"Зависимости: блокирующих проблем {len(deps_result['blocking'])}")
    if tests_result.get("ran") and not tests_result.get("ok"):
        blockers.append("Тесты завершились с ошибкой")
    if tests_result.get("required") and not tests_result.get("ran"):
        blockers.append("Тесты обязательны, но не запускались")
    if sbom_errors:
        blockers.append("SBOM не прошёл проверку: " + "; ".join(sbom_errors))
    if source_result.get("state_5_14_3_3") == "F":
        blockers.extend(source_result.get("problems", []))
    for result in (secrets_result, sast_result, deps_result):
        for item in result.get("expired", []):
            blockers.append(
                f"Истекло решение по {item.get('kind')}: {item.get('reason', '')} "
                f"(срок {item.get('until', '')})"
            )
    if release and not release.strip():
        blockers.append("Не указана версия выпуска")

    if not source_result.get("available"):
        warnings.append("Нет git-репозитория: целостность коммита не проверена")
    history = (secrets_result.get("history") or {})
    if secrets_result.get("enabled") and not history.get("available"):
        warnings.append(
            "История git не просканирована на секреты: " + str(history.get("note", "причина не указана"))
        )
    for warning in (sast_result.get("external") or {}).get("warnings", []):
        warnings.append(warning)
    if not tests_result.get("ran"):
        warnings.append("Тесты не запускались: функциональное тестирование не подтверждено")
    if not sbom_result.get("enabled"):
        warnings.append("SBOM отключён")
    warnings.extend(sbom_result.get("warnings", []))
    missing_org = [item["artifact"] for item in org["items"] if item["state"] != "P"]
    if missing_org:
        warnings.append(
            "Не предъявлены организационные артефакты: " + ", ".join(missing_org)
        )

    manifest = _manifest(
        root,
        cfg,
        model,
        artifacts_check,
        secrets_result,
        sast_result,
        deps_result,
        tests_result,
        sbom_result,
        source_result,
        org,
        release or "",
    )
    evidence = model.evaluate(manifest, [x.get("process") for x in cfg.get("scope", {}).get("exclude", [])])
    if evidence.overall != "confirmed":
        warnings.append(f"Полнота свидетельств: {evidence.overall}")

    result: dict[str, Any] = {
        "generated": utc_now(),
        "profile": profile_name,
        "ok": not blockers,
        "strict_ok": not blockers and evidence.overall == "confirmed" and not missing_org,
        "blockers": blockers,
        "warnings": warnings,
        "artifacts": artifacts_check,
        "secrets": secrets_result,
        "sast": sast_result,
        "deps": deps_result,
        "tests": tests_result,
        "sbom": sbom_result,
        "source": source_result,
        "org": org,
        "hashes": [],
        "model": {
            "version": stats["version"],
            "processes": stats["processes"],
            "requirements": stats["requirements"],
            "artifacts": stats["artifacts"],
            "labels": {aid: art.label for aid, art in model.artifact.items()},
        },
        "session": {},
        "manifest": manifest,
        "evidence": evidence.to_dict(),
    }
    if session:
        session_path = ensure_within(root, root / session)
        if session_path.is_file():
            result["session"] = {
                "path": relative(root, session_path),
                "sha256": sha256_file(session_path),
            }
        else:
            result["warnings"].append(f"Карточка сессии не найдена: {session}")

    if strict and not result["strict_ok"]:
        result["ok"] = False
        if evidence.overall != "confirmed":
            result["blockers"].append(
                f"Строгий режим: полнота свидетельств — {evidence.overall}"
            )
        if missing_org:
            result["blockers"].append(
                "Строгий режим: не предъявлены организационные артефакты"
            )

    report_dir = ensure_within(
        root,
        root / ".gost" / "reports" / f"{utc_now().replace(':', '').replace('-', '')}-{profile_name}",
    )
    report_dir.mkdir(parents=True, exist_ok=True)
    write_json(report_dir / "environment.json", _environment())
    write_json(report_dir / "secrets.json", secrets_result)
    write_json(report_dir / "sast.json", sast_result)
    write_json(report_dir / "deps.json", deps_result)
    write_json(report_dir / "tests.json", tests_result)
    write_json(report_dir / "source" / "integrity.json", source_result)
    write_json(report_dir / "unresolved.json", {
        "secrets": secrets_result.get("blocking", []),
        "sast": sast_result.get("blocking", []),
        "deps": deps_result.get("blocking", []),
        "tests": [] if tests_result.get("ok") else tests_result.get("note", ""),
        "accepted": [
            item
            for key in ("secrets", "sast", "deps")
            for item in result[key].get("findings", []) + result[key].get("issues", [])
            if item.get("verdict") == "accepted"
        ],
    })
    write_json(report_dir / "manifest.json", manifest)
    _write_states(report_dir, manifest)
    result["manifest_sha256"] = sha256_file(report_dir / "manifest.json")
    result["report_dir"] = relative(root, report_dir)
    result["report_paths"] = {
        "markdown": relative(root, report_dir / "report.md"),
        "json": relative(root, report_dir / "report.json"),
        "decision": relative(root, report_dir / "decision.json"),
        "manifest": relative(root, report_dir / "manifest.json"),
        "index": relative(root, report_dir / "index.json"),
    }
    result["release"] = {}
    if release and result["ok"]:
        result["release"] = _write_release(root, cfg, release, result, manifest, sbom_result)
    # Контрольные суммы считаются после записи релиза, чтобы запись о выпуске
    # и её индекс входили в SHA256SUMS. Каталог .gost/reports исключён.
    result["hashes"] = sbom_mod.write_hashes(root, cfg)
    markdown = _render_markdown(root, cfg, result, manifest, evidence, artifacts_check, org)
    atomic_write_text(report_dir / "report.md", markdown)
    result["report_paths"]["sha256"] = sha256_file(report_dir / "report.md")
    write_json(report_dir / "report.json", result)
    write_json(report_dir / "decision.json", {
        "decision": "pass" if result["ok"] else "fail",
        "strict": strict,
        "reasons": result["blockers"],
    })
    files = {
        p.relative_to(report_dir).as_posix(): sha256_file(p)
        for p in sorted(report_dir.rglob("*"))
        if p.is_file() and p.name != "index.json"
    }
    write_json(report_dir / "index.json", {"generator": f"gost-gate {__version__}", "files": files})
    result["report_paths"]["index_sha256"] = sha256_file(report_dir / "index.json")
    latest = root / ".gost" / "reports" / "latest.json"
    write_json(latest, {
        "generated": result["generated"],
        "ok": result["ok"],
        "strict_ok": result["strict_ok"],
        "profile": profile_name,
        "report": result["report_paths"]["markdown"],
        "decision": result["report_paths"]["decision"],
        "blockers": result["blockers"],
        "warnings": result["warnings"],
        "evidence": evidence.overall,
    })
    return result
