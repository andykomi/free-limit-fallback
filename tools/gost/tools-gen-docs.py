"""Генерирует docs/gost-56939/ARTIFACT-REGISTER.md и COMPLIANCE-MATRIX.md.

Запуск: python tools/gost/tools-gen-docs.py
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools" / "gost"))

from gostlib.config import load_config  # noqa: E402
from gostlib.model import Model  # noqa: E402

EVIDENCE = {
    "5.3.3.2": "`docs/security/SECURITY-REQUIREMENTS.md`",
    "5.6.3.2": "`docs/security/ARCHITECTURE.md`",
    "5.7.3.1": "`docs/security/THREAT-MODEL.md`",
    "5.8.3.1": "`SECURITY.md` (правила кодирования)",
    "5.9.3.2": "`docs/security/CODE-REVIEW.md`",
    "5.15.3.1": "`SECURITY.md` (секреты)",
    "5.15.3.2": "`SECURITY.md` (подпись кода)",
    "5.18.3.2": "`docs/security/TEST-REPORT.md`",
    "5.4.3.3": "`source/integrity.json` (git)",
    "5.14.3.3": "`source/integrity.json` (git)",
    "5.10.3.2": "`sast.json` (перечень правил)",
    "5.10.3.3": "`sast.json` (конфигурация)",
    "5.10.3.4": "`sast.json` (отчёт с разметкой)",
    "5.16.3.2": "`docs/security/SBOM.json`",
    "5.16.3.4": "`deps.json`",
    "5.17.3.4": "`deps.json` (закрепление действий)",
    "5.12.3.2": "`environment.json`",
    "5.18.3.3": "`tests.json`",
    "5.20.3.2": "`unresolved.json`",
    "5.20.3.4": "`docs/security/SBOM.json`, `docs/security/SHA256SUMS`",
    "5.21.3.2": "`docs/security/releases/<версия>.md`",
}


def main() -> int:
    (ROOT / "docs" / "gost-56939").mkdir(parents=True, exist_ok=True)
    model = Model.load(ROOT)
    cfg = load_config(ROOT)
    organizational = {str(k): str(v) for k, v in (cfg.get("organizational") or {}).items()}
    reverse: dict[str, list[str]] = {}
    for requirement, artifact in model.edges():
        reverse.setdefault(artifact, []).append(requirement)

    lines = [
        "# Реестр артефактов ГОСТ Р 56939-2024",
        "",
        "Таблица построена по машиночитаемой модели `compliance/model/gost-r-56939-2024.json`.",
        "Колонка «Учитывается в требованиях» показывает, какие требования стандарта ссылаются",
        "на артефакт. Колонка «Доказательство» указывает, где искать свидетельство в проекте.",
        "Состояние P/N/F определяется шлюзом и хранится в `.gost/reports/latest.json`.",
        "",
        "| Артефакт | Содержание | Процесс | Учитывается в требованиях | Доказательство |",
        "|---|---|---|---|---|",
    ]
    count = 0
    for process in model.processes + model.annex:
        for artifact in process.artifacts:
            count += 1
            evidence = EVIDENCE.get(artifact.id) or organizational.get(artifact.id, "не предъявлено")
            requirements = ", ".join(sorted(reverse.get(artifact.id, []))) or "—"
            label = artifact.label.replace("|", "\\|")
            lines.append(
                f"| {artifact.id} | {label} | {process.id} | {requirements} | {evidence} |"
            )
    lines.append("")
    lines.append(f"Всего артефактов в модели: {count}.")
    (ROOT / "docs" / "gost-56939" / "ARTIFACT-REGISTER.md").write_text(
        "\n".join(lines) + "\n", encoding="utf-8", newline="\n"
    )

    matrix = [
        "# Матрица процессов ГОСТ Р 56939-2024",
        "",
        "Матрица связывает процессы стандарта с реализованными техническими мерами и",
        "организационными документами проекта. Это карта свидетельств, а не оценка",
        "соответствия: оценка проводится по отдельной методике (п. 4.4 стандарта).",
        "",
        "| Процесс | Требований | Реализация в проекте |",
        "|---|---|---|",
    ]
    implementation = {
        "5.1": "`docs/security/ORG-POLICIES.md` (планирование), карточки сессий",
        "5.2": "`docs/security/ORG-POLICIES.md` (обучение)",
        "5.3": "`docs/security/SECURITY-REQUIREMENTS.md`, `SECURITY.md`",
        "5.4": "git-история, карточки сессий, `source/integrity.json`",
        "5.5": "`docs/security/VULNERABILITY-REGISTER.md`, запросы на изменение",
        "5.6": "`docs/security/ARCHITECTURE.md`",
        "5.7": "`docs/security/THREAT-MODEL.md`, `docs/security/ARCHITECTURE.md`",
        "5.8": "`SECURITY.md`, `docs/security/SECURITY-REQUIREMENTS.md`, `sast`",
        "5.9": "`docs/security/CODE-REVIEW.md`",
        "5.10": "`gost.py sast` и внешние анализаторы, `sast.json`",
        "5.11": "динамический анализ не подключён (ограничение)",
        "5.12": "`environment.json`, CI-сборка",
        "5.13": "CI-сборка, контрольные суммы; журнал сборки не предъявлен",
        "5.14": "git-дерево, подписи, `source/integrity.json`",
        "5.15": "`gost.py secrets`, `SECURITY.md`, `.gost/triage.json`",
        "5.16": "`gost.py deps`, `gost.py sbom`, `deps.json`",
        "5.17": "`deps.json` (закрепление действий), антивирусная проверка не подключена",
        "5.18": "`gate --run-tests`, `docs/security/TEST-REPORT.md`, `tests.json`",
        "5.19": "`docs/security/TEST-REPORT.md` (нефункциональные проверки), `docs/security/ARCHITECTURE.md` (сверка)",
        "5.20": "`gate`, `docs/security/RELEASE-RECORD.md`, `docs/security/SHA256SUMS`",
        "5.21": "`gate --release`, запись о выпуске, SBOM",
        "5.22": "`docs/security/ORG-POLICIES.md` (поддержка)",
        "5.23": "`docs/security/VULNERABILITY-REGISTER.md`",
        "5.24": "`docs/security/ORG-POLICIES.md` (проверки при эксплуатации)",
        "5.25": "`docs/security/ORG-POLICIES.md` (вывод из эксплуатации)",
    }
    for process in model.processes:
        matrix.append(
            f"| {process.id} {process.title.replace('|', '\\|')} | {len(process.requirements)} | "
            f"{implementation.get(process.id, '—')} |"
        )
    matrix.extend(
        [
            "",
            "## Как читать состояния",
            "",
            "- `P` — свидетельство подтверждает артефакт;",
            "- `N` — артефакт не предъявлен (нужно собрать доказательство);",
            "- `F` — свидетельство опровергает артефакт (блокер).",
            "",
            "Актуальное состояние по каждому артефакту — в `.gost/reports/latest.json` и",
            "`docs/gost-56939/ARTIFACT-REGISTER.md`.",
        ]
    )
    (ROOT / "docs" / "gost-56939" / "COMPLIANCE-MATRIX.md").write_text(
        "\n".join(matrix) + "\n", encoding="utf-8", newline="\n"
    )
    print("ARTIFACT-REGISTER.md и COMPLIANCE-MATRIX.md обновлены")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
