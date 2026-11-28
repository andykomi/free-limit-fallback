"""Машиночитаемая модель ГОСТ Р 56939-2024 и оценка свидетельств (P/N/F).

Модель — производная от открытой модели rbpo-evidence (CC BY 4.0), см.
compliance/NOTICE.md. Это не официальный текст стандарта.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable

from .util import GostError

MODEL_RELATIVE = Path("compliance/model/gost-r-56939-2024.json")
OBLIGATIONS = ("mandatory", "recommended", "discretionary")
CONTENTS = ("required", "optional")
STATES = ("P", "N", "F")

STATUS_RU = {
    "refuted": "опровергнуто",
    "missing": "не хватает свидетельств",
    "confirmed": "подтверждено",
    "excluded": "вне области",
    "optional": "по усмотрению, не предъявлено",
}
OVERALL_RU = {
    "refuted": "есть опровергнутые свидетельства",
    "missing": "свидетельств не хватает",
    "confirmed": "полнота свидетельств подтверждена",
}
STATE_RU = {"P": "подтверждает", "N": "не предъявлен", "F": "опровергает"}


@dataclass(frozen=True)
class Requirement:
    id: str
    label: str
    obligation: str
    process: str
    considers: tuple[str, ...] = ()
    if_applicable: bool = False


@dataclass(frozen=True)
class Artifact:
    id: str
    label: str
    content: str
    process: str


@dataclass
class Process:
    id: str
    title: str
    requirements: list[Requirement] = field(default_factory=list)
    artifacts: list[Artifact] = field(default_factory=list)
    informative: bool = False

    @property
    def discretionary(self) -> bool:
        return bool(self.requirements) and all(
            r.obligation == "discretionary" for r in self.requirements
        )

    @property
    def required_artifacts(self) -> list[Artifact]:
        if self.discretionary:
            return []
        return [a for a in self.artifacts if a.content == "required"]


@dataclass
class ProcessResult:
    id: str
    title: str
    status: str
    confirmed: list[str]
    missing: list[str]
    refuted: list[str]
    optional_missing: list[str]


@dataclass
class Impact:
    requirement: str
    process: str
    artifact: str
    state: str


@dataclass
class EvidenceReport:
    project: str
    overall: str
    processes: list[ProcessResult]
    impacts: list[Impact]
    counts: dict[str, int]
    presented: int
    total: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "project": self.project,
            "overall": self.overall,
            "overall_ru": OVERALL_RU[self.overall],
            "counts": self.counts,
            "artifacts_presented": self.presented,
            "artifacts_total": self.total,
            "processes": [p.__dict__ for p in self.processes],
            "cross_process_impacts": [i.__dict__ for i in self.impacts],
        }


def process_of(clause: str) -> str:
    return ".".join(clause.split(".")[:2])


def model_path(root: Path) -> Path:
    path = root / MODEL_RELATIVE
    if not path.is_file():
        raise GostError(
            f"Не найдена модель ГОСТ: {path}. "
            "Скопируйте каталог compliance/model из каркаса безопасности."
        )
    return path


class Model:
    """Загруженная модель стандарта с проверкой целостности."""

    def __init__(self, data: dict, source: Path | None = None):
        self.data = data
        self.source = source
        self.standard: dict = data.get("standard", {})
        self.version: str = str(data.get("model_version", ""))
        self.processes: list[Process] = []
        self.annex: list[Process] = []
        for key, target, informative in (
            ("processes", self.processes, False),
            ("annex", self.annex, True),
        ):
            for item in data.get(key, []) or []:
                proc = Process(
                    id=str(item["id"]),
                    title=str(item["title"]),
                    informative=informative or bool(item.get("informative", False)),
                )
                for req in item.get("requirements", []) or []:
                    proc.requirements.append(
                        Requirement(
                            id=str(req["id"]),
                            label=str(req["label"]),
                            obligation=str(req["obligation"]),
                            process=proc.id,
                            considers=tuple(str(x) for x in req.get("considers", []) or []),
                            if_applicable=bool(req.get("if_applicable", False)),
                        )
                    )
                for art in item.get("artifacts", []) or []:
                    proc.artifacts.append(
                        Artifact(
                            id=str(art["id"]),
                            label=str(art["label"]),
                            content=str(art["content"]),
                            process=proc.id,
                        )
                    )
                target.append(proc)
        self.process: dict[str, Process] = {p.id: p for p in self.processes + self.annex}
        self.requirement: dict[str, Requirement] = {
            r.id: r for p in self.process.values() for r in p.requirements
        }
        self.artifact: dict[str, Artifact] = {
            a.id: a for p in self.process.values() for a in p.artifacts
        }
        self.validate()

    @classmethod
    def load(cls, root: Path) -> "Model":
        path = model_path(root)
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise GostError(f"Не удалось прочитать модель {path}: {exc}") from exc
        return cls(data, path)

    def validate(self) -> None:
        errors: list[str] = []
        seen: dict[str, int] = {}
        for proc in self.process.values():
            if not (proc.id.startswith("5.") or proc.id.startswith("A.")):
                errors.append(f"неверный номер процесса {proc.id}")
            seen[proc.id] = seen.get(proc.id, 0) + 1
            for req in proc.requirements:
                seen[req.id] = seen.get(req.id, 0) + 1
                if not req.id.startswith(f"{proc.id}.2."):
                    errors.append(f"требование {req.id} не относится к процессу {proc.id}")
                if req.obligation not in OBLIGATIONS:
                    errors.append(f"{req.id}: неизвестная обязательность {req.obligation}")
                if not req.label.strip():
                    errors.append(f"{req.id}: пустая формулировка")
                for target in req.considers:
                    if target not in self.artifact:
                        errors.append(f"{req.id}: ссылка на несуществующий артефакт {target}")
            for art in proc.artifacts:
                seen[art.id] = seen.get(art.id, 0) + 1
                if not art.id.startswith(f"{proc.id}.3."):
                    errors.append(f"артефакт {art.id} не относится к процессу {proc.id}")
                if art.content not in CONTENTS:
                    errors.append(f"{art.id}: неизвестный признак содержания {art.content}")
                if not art.label.strip():
                    errors.append(f"{art.id}: пустая формулировка")
        errors.extend(f"номер {key} встречается {value} раз" for key, value in seen.items() if value > 1)
        if errors:
            raise GostError("Модель ГОСТ повреждена: " + "; ".join(errors))

    def edges(self) -> list[tuple[str, str]]:
        return [
            (req.id, target)
            for proc in self.processes
            for req in proc.requirements
            for target in req.considers
        ]

    def stats(self) -> dict[str, Any]:
        requirements = [r for p in self.processes for r in p.requirements]
        artifacts = [a for p in self.processes for a in p.artifacts]
        return {
            "processes": len(self.processes),
            "requirements": len(requirements),
            "artifacts": len(artifacts),
            "mandatory": sum(1 for r in requirements if r.obligation == "mandatory"),
            "recommended": sum(1 for r in requirements if r.obligation == "recommended"),
            "discretionary": sum(1 for r in requirements if r.obligation == "discretionary"),
            "edges": len(self.edges()),
            "version": self.version,
        }

    def evaluate(self, manifest: dict[str, Any], excluded: Iterable[str] = ()) -> EvidenceReport:
        """Оценивает полноту свидетельств по трём состояниям P/N/F."""
        states: dict[str, str] = {}
        for artifact_id, value in (manifest.get("artifacts") or {}).items():
            state = value.get("state", "N") if isinstance(value, dict) else str(value)
            if state not in STATES:
                raise GostError(f"Манифест: {artifact_id}: состояние {state!r}, допустимо P/N/F")
            if artifact_id not in self.artifact:
                raise GostError(f"Манифест: неизвестный артефакт {artifact_id}")
            states[artifact_id] = state
        excluded_set = set(excluded)

        results: list[ProcessResult] = []
        for proc in self.processes:
            confirmed = [a.id for a in proc.artifacts if states.get(a.id) == "P"]
            refuted = [a.id for a in proc.artifacts if states.get(a.id) == "F"]
            required = [a for a in proc.required_artifacts]
            missing = [a.id for a in required if states.get(a.id) == "N"]
            optional_missing = [
                a.id for a in proc.artifacts if a not in required and states.get(a.id) == "N"
            ]
            if proc.id in excluded_set:
                status = "excluded"
            elif refuted:
                status = "refuted"
            elif missing:
                status = "missing"
            elif proc.discretionary and not confirmed:
                status = "optional"
            else:
                status = "confirmed"
            results.append(
                ProcessResult(proc.id, proc.title, status, confirmed, missing, refuted, optional_missing)
            )

        in_scope = {r.id for r in results if r.status != "excluded"}
        impacts: list[Impact] = []
        for requirement_id, artifact_id in self.edges():
            req_process = process_of(requirement_id)
            art_process = process_of(artifact_id)
            if req_process == art_process or req_process not in in_scope or art_process in excluded_set:
                continue
            state = states.get(artifact_id, "N")
            if state != "P":
                impacts.append(Impact(requirement_id, req_process, artifact_id, state))

        counts: dict[str, int] = {}
        for result in results:
            counts[result.status] = counts.get(result.status, 0) + 1
        if counts.get("refuted"):
            overall = "refuted"
        elif counts.get("missing"):
            overall = "missing"
        else:
            overall = "confirmed"
        total = sum(len(p.artifacts) for p in self.processes)
        process_ids = {p.id for p in self.processes}
        presented = sum(
            1
            for a in self.artifact.values()
            if a.process in process_ids and states.get(a.id) != "N"
        )
        return EvidenceReport(
            project=str(manifest.get("project", "")),
            overall=overall,
            processes=results,
            impacts=impacts,
            counts=counts,
            presented=presented,
            total=total,
        )


def empty_manifest(project: str) -> dict[str, Any]:
    return {
        "schema": "rbpo-evidence/manifest/v1",
        "project": project,
        "standard": "ГОСТ Р 56939-2024",
        "source": {},
        "scope": {"exclude": []},
        "artifacts": {},
    }
