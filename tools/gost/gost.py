#!/usr/bin/env python3
"""gost-gate: шлюз безопасной разработки по ГОСТ Р 56939-2024.

Команды:
  init                 создать каркас .gost, SECURITY.md и документов
  session new|list     карточка сессии и журнал сессий
  gate                 полный технический шлюз
  secrets|sast|deps    отдельные проверки
  sbom                 сформировать CycloneDX SBOM
  model                показать модель стандарта
  triage check         проверить разметку рисков
  verify               проверить SHA256SUMS
  doctor               проверить окружение

Коды выхода: 0 — успех, 1 — блокирующие находки, 2 — ошибка конфигурации/входа.
"""

from __future__ import annotations

import argparse
import copy
import json
import shlex
import shutil
import sys
from pathlib import Path
from typing import Any

# При запуске как скрипта каталог tools/gost уже в sys.path.
from gostlib import __version__
from gostlib import deps as deps_mod
from gostlib import gate as gate_mod
from gostlib import sast as sast_mod
from gostlib import sbom as sbom_mod
from gostlib import secrets as secrets_mod
from gostlib.config import DEFAULTS, PROFILES, load_config, profile as profile_of, required_artifacts, save_config
from gostlib.model import Model
from gostlib.triage import Triage
from gostlib.util import (
    GostError,
    ensure_within,
    load_json,
    read_text,
    relative,
    safe_slug,
    sha256_file,
    today_iso,
    write_json,
)

TOOLKIT_ROOT = Path(__file__).resolve().parents[2]
TEMPLATES = Path(__file__).resolve().parent / "templates"

TEMPLATE_MAP = {
    "SECURITY.md.tmpl": "SECURITY.md",
    "SECURITY-REQUIREMENTS.md.tmpl": "docs/security/SECURITY-REQUIREMENTS.md",
    "ARCHITECTURE.md.tmpl": "docs/security/ARCHITECTURE.md",
    "THREAT-MODEL.md.tmpl": "docs/security/THREAT-MODEL.md",
    "VULNERABILITY-REGISTER.md.tmpl": "docs/security/VULNERABILITY-REGISTER.md",
    "TEST-REPORT.md.tmpl": "docs/security/TEST-REPORT.md",
    "CODE-REVIEW.md.tmpl": "docs/security/CODE-REVIEW.md",
    "ORG-POLICIES.md.tmpl": "docs/security/ORG-POLICIES.md",
    "RELEASE-RECORD.md.tmpl": "docs/security/RELEASE-RECORD.md",
}

ORG_ARTIFACTS = (
    "5.1.3.3", "5.1.3.4", "5.1.3.5",
    "5.2.3.2", "5.2.3.5",
    "5.3.3.1",
    "5.4.3.1",
    "5.5.3.1", "5.5.3.2",
    "5.6.3.1", "5.6.3.3",
    "5.7.3.2", "5.7.3.4",
    "5.8.3.1",
    "5.9.3.1",
    "5.10.3.1",
    "5.11.3.1", "5.11.3.3", "5.11.3.4",
    "5.12.3.1",
    "5.13.3.1", "5.13.3.3",
    "5.14.3.1", "5.14.3.2",
    "5.15.3.1", "5.15.3.2",
    "5.16.3.1",
    "5.17.3.1", "5.17.3.2", "5.17.3.3",
    "5.18.3.1",
    "5.19.3.1",
    "5.20.3.1", "5.20.3.3",
    "5.21.3.1", "5.21.3.3", "5.21.3.4",
    "5.22.3.1", "5.22.3.3", "5.22.3.5",
    "5.23.3.1",
    "5.24.3.1",
    "5.25.3.1",
)


def _organizational_map() -> dict[str, str]:
    return {
        artifact: f"docs/security/ORG-POLICIES.md#p{artifact.split('.')[0]}-{artifact.split('.')[1]}"
        for artifact in ORG_ARTIFACTS
    }


def _print(message: str = "") -> None:
    print(message)


def _render(template: Path, values: dict[str, str]) -> str:
    text = template.read_text(encoding="utf-8")
    for key, value in values.items():
        text = text.replace("{{" + key + "}}", value)
    if "{{" in text or "}}" in text:
        raise GostError(f"В шаблоне {template.name} остались неразрешённые подстановки")
    return text


def _write_if_missing(path: Path, text: str, force: bool) -> bool:
    if path.exists() and not force:
        return False
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8", newline="\n")
    return True


def _require_config(root: Path) -> dict:
    path = root / ".gost" / "config.json"
    if not path.is_file():
        raise GostError(
            f"Не найден {relative(root, path)}. Сначала выполните: "
            f"python tools/gost/gost.py --root \"{root}\" init --project \"{root.name}\""
        )
    return load_config(root)


def cmd_init(args: argparse.Namespace) -> int:
    root = args.root.resolve()
    project = args.project or root.name or "project"
    owner = args.owner or "не назначен"
    values = {
        "PROJECT": project,
        "OWNER": owner,
        "PROFILE": args.profile,
        "VERSION": args.version,
        "DATE": today_iso(),
    }
    config_path = root / ".gost" / "config.json"
    created: list[str] = []
    skipped: list[str] = []

    cfg = copy.deepcopy(DEFAULTS)
    cfg["project"] = {
        "name": project,
        "version": args.version,
        "owner": owner,
        "profile": args.profile,
    }
    cfg["organizational"] = _organizational_map()
    cfg["tests"]["required"] = bool(args.test_command)
    if args.test_command:
        cfg["tests"]["command"] = shlex.split(args.test_command)
    if config_path.exists() and not args.force:
        skipped.append(relative(root, config_path))
    else:
        save_config(root, cfg)
        created.append(relative(root, config_path))

    triage_path = root / ".gost" / "triage.json"
    if triage_path.exists() and not args.force:
        skipped.append(relative(root, triage_path))
    else:
        write_json(triage_path, {"sast": [], "secrets": [], "dependencies": []})
        created.append(relative(root, triage_path))

    for template_name, target_name in TEMPLATE_MAP.items():
        template = TEMPLATES / template_name
        if not template.is_file():
            raise GostError(f"Не найден шаблон {template}")
        target = root / target_name
        if _write_if_missing(target, _render(template, values), args.force):
            created.append(target_name)
        else:
            skipped.append(target_name)

    sessions = root / "docs" / "security" / "sessions"
    sessions.mkdir(parents=True, exist_ok=True)
    index = sessions / "INDEX.md"
    if _write_if_missing(
        index,
        "# Журнал сессий\n\n"
        "| Дата | Сессия | Владелец | Итог шлюза | Карточка |\n"
        "|---|---|---|---|---|\n",
        args.force,
    ):
        created.append(relative(root, index))

    model_source = TOOLKIT_ROOT / "compliance" / "model" / "gost-r-56939-2024.json"
    model_target = root / "compliance" / "model" / "gost-r-56939-2024.json"
    if model_source.is_file() and not model_target.exists():
        model_target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(model_source, model_target)
        created.append(relative(root, model_target))
    notice_source = TOOLKIT_ROOT / "compliance" / "NOTICE.md"
    notice_target = root / "compliance" / "NOTICE.md"
    if notice_source.is_file() and not notice_target.exists():
        notice_target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(notice_source, notice_target)
        created.append(relative(root, notice_target))

    _print(f"Каркас ГОСТ Р 56939-2024: {project}")
    _print(f"Профиль: {args.profile}; владелец: {owner}")
    for item in created:
        _print(f"  создано: {item}")
    for item in skipped:
        _print(f"  сохранено без изменений: {item}")
    _print("")
    _print("Дальше: заполните документы, затем выполните")
    _print(f"  python tools/gost/gost.py --root \"{root}\" gate --run-tests")
    return 0


def cmd_session_new(args: argparse.Namespace) -> int:
    root = args.root.resolve()
    cfg = _require_config(root)
    title = args.title.strip()
    if not title:
        raise GostError("Не указан заголовок сессии (--title)")
    slug = safe_slug(title, fallback="session")
    date = today_iso()
    target = root / "docs" / "security" / "sessions" / f"{date}-{slug}.md"
    if target.exists() and not args.force:
        raise GostError(f"Карточка уже существует: {relative(root, target)}; используйте --force")
    template = TEMPLATES / "SESSION.md.tmpl"
    if not template.is_file():
        raise GostError(f"Не найден шаблон {template}")
    values = {
        "TITLE": title,
        "DATE": date,
        "OWNER": args.owner or str(cfg.get("project", {}).get("owner", "не назначен")),
        "PROFILE": profile_of(cfg),
        "PROJECT": str(cfg.get("project", {}).get("name", root.name)),
    }
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(_render(template, values), encoding="utf-8", newline="\n")
    index = target.parent / "INDEX.md"
    if not index.exists():
        index.write_text(
            "# Журнал сессий\n\n| Дата | Сессия | Владелец | Итог шлюза | Карточка |\n"
            "|---|---|---|---|---|\n",
            encoding="utf-8",
            newline="\n",
        )
    text = index.read_text(encoding="utf-8")
    link = f"{date}-{slug}.md"
    if f"]({link})" not in text:
        safe_title = title.replace("|", "\\|")
        safe_owner = values["OWNER"].replace("|", "\\|")
        text += f"| {date} | {safe_title} | {safe_owner} | — | [открыть]({link}) |\n"
        index.write_text(text, encoding="utf-8", newline="\n")
    _print(f"Создана карточка сессии: {relative(root, target)}")
    return 0


def cmd_session_list(args: argparse.Namespace) -> int:
    root = args.root.resolve()
    sessions = root / "docs" / "security" / "sessions"
    if not sessions.is_dir():
        _print("Карточек сессий нет.")
        return 0
    files = sorted(p for p in sessions.glob("*.md") if p.name != "INDEX.md")
    if not files:
        _print("Карточек сессий нет.")
        return 0
    for path in files:
        _print(relative(root, path))
    return 0


def _summary(result: dict[str, Any], root: Path) -> None:
    evidence = result.get("evidence", {})
    _print("")
    _print(f"Технический шлюз: {'PASS' if result.get('ok') else 'FAIL'}")
    _print(f"Строгий режим: {'PASS' if result.get('strict_ok') else 'FAIL'}")
    _print(f"Полнота свидетельств: {evidence.get('overall', '')} "
           f"({evidence.get('artifacts_presented', 0)} из {evidence.get('artifacts_total', 0)})")
    _print(f"Отчёт: {result.get('report_paths', {}).get('markdown', '')}")
    _print(f"Решение: {result.get('report_paths', {}).get('decision', '')}")
    if result.get("release"):
        _print(f"Запись о выпуске: {result['release'].get('path', '')}")
    blockers = result.get("blockers") or []
    if blockers:
        _print("")
        _print("Блокеры:")
        for item in blockers:
            _print(f"  - {item}")
    warnings = result.get("warnings") or []
    if warnings:
        _print("")
        _print("Предупреждения:")
        for item in warnings:
            _print(f"  - {item}")


def cmd_gate(args: argparse.Namespace) -> int:
    root = args.root.resolve()
    _require_config(root)
    result = gate_mod.run(
        root,
        profile=args.profile,
        session=args.session,
        release=args.release,
        run_tests_flag=args.run_tests,
        online=args.online,
        strict=args.strict,
    )
    if args.json:
        _print(json.dumps(result, ensure_ascii=False, indent=2))
    else:
        _summary(result, root)
    return 0 if result.get("ok") else 1


def _scan_command(kind: str, args: argparse.Namespace) -> int:
    root = args.root.resolve()
    cfg = _require_config(root)
    triage = Triage.load(root / str(cfg.get("triage", ".gost/triage.json")))
    if kind == "secrets":
        data = secrets_mod.scan(root, cfg, triage)
        count = len(data.get("findings", []))
        blocking = data.get("blocking", [])
        history = data.get("history") or {}
        history_note = (
            f"история: добавленных строк {history.get('scanned', 0)}, "
            f"коммитов со срабатываниями {history.get('commits', 0)}"
            if history.get("available") and history.get("enabled")
            else f"история: {history.get('note', 'не проверена')}"
        )
        _print(f"Секреты: найдено {count}, блокирующих {len(blocking)}, "
               f"подавлено {len(data.get('suppressed', []))}, файлов {data.get('scanned', 0)}, "
               f"{history_note}")
    elif kind == "sast":
        data = sast_mod.scan(root, cfg, triage)
        count = len(data.get("findings", []))
        blocking = data.get("blocking", [])
        external = data.get("external") or {}
        tools = ", ".join(external.get("tools") or []) or "нет"
        _print(f"SAST: срабатываний {count}, блокирующих {len(blocking)}, "
               f"файлов {data.get('scanned', 0)}, внешние инструменты: {tools}")
    elif kind == "deps":
        if args.online:
            cfg["deps"]["online"] = True
        data = deps_mod.scan(root, cfg, triage)
        count = len(data.get("issues", []))
        blocking = data.get("blocking", [])
        _print(f"Зависимости: компонентов {len(data.get('components', []))}, "
               f"проблем {count}, блокирующих {len(blocking)}")
    elif kind == "sbom":
        cfg = load_config(root)
        deps_data = deps_mod.scan(root, cfg, triage)
        data = sbom_mod.write(root, cfg, deps_data.get("components", []))
        _print(f"SBOM: {data.get('path', '')}; компонентов {data.get('components', 0)}; "
               f"спецификация {data.get('specVersion', '')}")
        blocking = []
    else:
        raise GostError(f"Неизвестная проверка: {kind}")
    if args.json:
        _print(json.dumps(data, ensure_ascii=False, indent=2))
    for item in blocking[:20]:
        name = item.get("rule") or item.get("package") or item.get("kind") or "—"
        _print(f"  блокер: {name} — {item.get('path', '')}:{item.get('line', '')}")
    if len(blocking) > 20:
        _print(f"  … ещё {len(blocking) - 20} блокеров; полный список в --json")
    return 0 if not blocking else 1


def cmd_model(args: argparse.Namespace) -> int:
    root = args.root.resolve()
    model = Model.load(root)
    stats = model.stats()
    if args.json:
        _print(json.dumps({"stats": stats, "processes": [
            {
                "id": p.id,
                "title": p.title,
                "requirements": len(p.requirements),
                "artifacts": len(p.artifacts),
                "informative": p.informative,
            }
            for p in model.processes
        ]}, ensure_ascii=False, indent=2))
        return 0
    _print(f"Модель: {model.version or 'без версии'}")
    _print(f"Процессов: {stats['processes']}; требований: {stats['requirements']}; "
           f"артефактов: {stats['artifacts']}; связей: {stats['edges']}")
    _print(f"Обязательность: mandatory {stats['mandatory']}, "
           f"recommended {stats['recommended']}, discretionary {stats['discretionary']}")
    _print("")
    _print("| Процесс | Требований | Артефактов |")
    _print("|---|---|---|")
    for proc in model.processes:
        _print(f"| {proc.id} {proc.title} | {len(proc.requirements)} | {len(proc.artifacts)} |")
    return 0


def cmd_triage_check(args: argparse.Namespace) -> int:
    root = args.root.resolve()
    cfg = _require_config(root)
    path = root / str(cfg.get("triage", ".gost/triage.json"))
    triage = Triage.load(path)
    _print(f"Разметка: {relative(root, path)}")
    _print(f"Записей: {len(triage.entries)} "
           f"(sast {sum(1 for e in triage.entries if e.kind == 'sast')}, "
           f"secrets {sum(1 for e in triage.entries if e.kind == 'secret')}, "
           f"dependencies {sum(1 for e in triage.entries if e.kind == 'dependency')})")
    for entry in triage.entries:
        until = entry.until.isoformat() if entry.until else "—"
        _print(f"  {entry.kind}: {entry.verdict} до {until} — {entry.reason}")
    return 0


def cmd_verify(args: argparse.Namespace) -> int:
    root = args.root.resolve()
    path = ensure_within(root, root / args.file)
    if not path.is_file():
        raise GostError(f"Файл контрольных сумм не найден: {relative(root, path)}")
    bad: list[str] = []
    missing: list[str] = []
    checked = 0
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split("  ", 1)
        if len(parts) != 2:
            bad.append(f"строка {number}: неверный формат")
            continue
        digest, rel = parts
        target = (root / rel).resolve()
        if root not in target.parents and target != root:
            bad.append(f"строка {number}: путь вне проекта {rel}")
            continue
        if not target.is_file():
            missing.append(rel)
            continue
        checked += 1
        actual = sha256_file(target)
        if actual != digest:
            bad.append(f"{rel}: ожидалось {digest}, получено {actual}")
    _print(f"Проверено файлов: {checked}; отсутствует: {len(missing)}; несовпадений: {len(bad)}")
    for item in missing:
        _print(f"  отсутствует: {item}")
    for item in bad:
        _print(f"  ошибка: {item}")
    return 0 if not bad and not missing else 1


def cmd_doctor(args: argparse.Namespace) -> int:
    root = args.root.resolve()
    problems: list[str] = []
    _print(f"Python: {sys.version.split()[0]} ({sys.executable})")
    _print(f"Корень: {root}")
    _print(f"Инструмент: {TOOLKIT_ROOT}")
    if not (root / ".gost" / "config.json").is_file():
        problems.append("нет .gost/config.json (выполните init)")
    model = root / "compliance" / "model" / "gost-r-56939-2024.json"
    if not model.is_file():
        problems.append(f"нет модели {relative(root, model)}")
    else:
        try:
            data = Model.load(root)
            stats = data.stats()
            _print(f"Модель: {stats['processes']} процессов, {stats['requirements']} требований, "
                   f"{stats['artifacts']} артефактов")
        except GostError as exc:
            problems.append(str(exc))
    if shutil.which("git"):
        _print("git: найден")
    else:
        problems.append("git не найден: контроль целостности будет N")
    if problems:
        _print("")
        _print("Проблемы:")
        for item in problems:
            _print(f"  - {item}")
        return 2
    _print("Окружение пригодно для запуска шлюза.")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="gost-gate",
        description="Шлюз безопасной разработки по ГОСТ Р 56939-2024",
    )
    parser.add_argument("--root", type=Path, default=Path.cwd(), help="корень проекта")
    parser.add_argument("--version", action="version", version=f"gost-gate {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    init = sub.add_parser("init", help="создать каркас проекта")
    init.add_argument("--project", default="", help="название проекта")
    init.add_argument("--owner", default="", help="владелец процесса")
    init.add_argument("--profile", choices=PROFILES, default="P2", help="профиль строгости")
    init.add_argument("--version-tag", dest="version", default="0.1.0", help="версия проекта")
    init.add_argument("--test-command", default="", help="команда тестов (строка, без shell)")
    init.add_argument("--force", action="store_true", help="перезаписать существующие файлы")
    init.set_defaults(func=cmd_init)

    session = sub.add_parser("session", help="карточки сессий")
    session_sub = session.add_subparsers(dest="session_command", required=True)
    new = session_sub.add_parser("new", help="создать карточку сессии")
    new.add_argument("--title", required=True)
    new.add_argument("--owner", default="")
    new.add_argument("--force", action="store_true")
    new.set_defaults(func=cmd_session_new)
    listing = session_sub.add_parser("list", help="список карточек")
    listing.set_defaults(func=cmd_session_list)

    gate = sub.add_parser("gate", help="полный технический шлюз")
    gate.add_argument("--profile", choices=PROFILES, default=None)
    gate.add_argument("--session", default=None, help="путь к карточке сессии")
    gate.add_argument("--release", default=None, help="версия выпуска")
    gate.add_argument("--run-tests", action="store_true")
    gate.add_argument("--online", action="store_true", help="онлайн-аудит зависимостей")
    gate.add_argument("--strict", action="store_true", help="требовать полную полноту свидетельств")
    gate.add_argument("--json", action="store_true")
    gate.set_defaults(func=cmd_gate)

    for name, help_text in (
        ("secrets", "поиск секретов"),
        ("sast", "статический анализ"),
        ("deps", "инвентаризация зависимостей"),
        ("sbom", "сформировать SBOM"),
    ):
        command = sub.add_parser(name, help=help_text)
        command.add_argument("--json", action="store_true")
        if name == "deps":
            command.add_argument("--online", action="store_true")
        command.set_defaults(func=lambda args, kind=name: _scan_command(kind, args))

    model = sub.add_parser("model", help="модель стандарта")
    model.add_argument("--json", action="store_true")
    model.set_defaults(func=cmd_model)

    triage = sub.add_parser("triage", help="разметка рисков")
    triage_sub = triage.add_subparsers(dest="triage_command", required=True)
    check = triage_sub.add_parser("check", help="проверить разметку")
    check.set_defaults(func=cmd_triage_check)

    verify = sub.add_parser("verify", help="проверить SHA256SUMS")
    verify.add_argument("--file", default="docs/security/SHA256SUMS")
    verify.set_defaults(func=cmd_verify)

    doctor = sub.add_parser("doctor", help="проверить окружение")
    doctor.set_defaults(func=cmd_doctor)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except GostError as exc:
        print(f"Ошибка: {exc}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("Прервано.", file=sys.stderr)
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
