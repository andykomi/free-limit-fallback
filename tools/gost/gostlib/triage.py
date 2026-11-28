"""Разметка срабатываний: ложные, принятые и подтверждённые риски с истечением срока."""

from __future__ import annotations

import datetime as dt
from dataclasses import dataclass
from fnmatch import fnmatchcase
from pathlib import Path
from typing import Any

from .util import GostError, load_json, today_iso

SAST_VERDICTS = ("false_positive", "accepted", "confirmed")
SECRET_VERDICTS = ("false_positive", "accepted", "confirmed")
DEP_VERDICTS = ("not_affected", "accepted", "confirmed")
CLEARING = {"false_positive", "not_affected"}
MAX_DAYS = 365


@dataclass
class Entry:
    kind: str
    verdict: str
    reason: str
    owner: str = ""
    rule: str = "*"
    path: str = "*"
    line: int | None = None
    fingerprint: str = "*"
    package: str = "*"
    ids: tuple[str, ...] = ()
    until: dt.date | None = None

    def expired(self, today: dt.date) -> bool:
        return self.until is not None and today > self.until

    def to_dict(self) -> dict[str, Any]:
        data: dict[str, Any] = {
            "verdict": self.verdict,
            "reason": self.reason,
            "owner": self.owner,
        }
        if self.kind == "sast":
            data.update(rule=self.rule, path=self.path)
            if self.line is not None:
                data["line"] = self.line
        elif self.kind == "secret":
            data.update(rule=self.rule, path=self.path, fingerprint=self.fingerprint)
        else:
            data.update(ids=list(self.ids), package=self.package)
        if self.until:
            data["until"] = self.until.isoformat()
        return data


def _date(value: Any, where: str) -> dt.date | None:
    if value in (None, ""):
        return None
    try:
        return dt.date.fromisoformat(str(value))
    except ValueError as exc:
        raise GostError(f"{where}: until={value!r}, ожидается ГГГГ-ММ-ДД") from exc


def _entry(kind: str, index: int, raw: dict, verdicts: tuple[str, ...], today: dt.date) -> Entry:
    where = f"{kind}[{index}]"
    verdict = str(raw.get("verdict", ""))
    reason = str(raw.get("reason", "")).strip()
    owner = str(raw.get("owner", "")).strip()
    if verdict not in verdicts:
        raise GostError(f"{where}: verdict={verdict!r}, допустимо: {', '.join(verdicts)}")
    if not reason:
        raise GostError(f"{where}: не указано обоснование (reason)")
    until = _date(raw.get("until"), where)
    if verdict != "confirmed":
        if not until:
            raise GostError(f"{where}: для verdict={verdict} требуется срок действия until")
        if until >= today and (until - today).days > MAX_DAYS:
            raise GostError(f"{where}: until={until} дальше {MAX_DAYS} дней; сократите срок")
    if kind == "sast":
        if not raw.get("rule"):
            raise GostError(f"{where}: не указано правило (rule)")
        return Entry(
            kind,
            verdict,
            reason,
            owner,
            rule=str(raw.get("rule", "*")),
            path=str(raw.get("path", "*")),
            line=int(raw["line"]) if raw.get("line") is not None else None,
            until=until,
        )
    if kind == "secret":
        if not raw.get("rule"):
            raise GostError(f"{where}: не указано правило (rule)")
        return Entry(
            kind,
            verdict,
            reason,
            owner,
            rule=str(raw.get("rule", "*")),
            path=str(raw.get("path", "*")),
            fingerprint=str(raw.get("fingerprint", "*")),
            until=until,
        )
    ids = raw.get("ids") or ([raw["id"]] if raw.get("id") else [])
    if not ids:
        raise GostError(f"{where}: не указан идентификатор уязвимости (id/ids)")
    return Entry(
        kind,
        verdict,
        reason,
        owner,
        package=str(raw.get("package", "*")),
        ids=tuple(str(x) for x in ids),
        until=until,
    )


class Triage:
    def __init__(self, entries: list[Entry], path: Path | None = None):
        self.entries = entries
        self.path = path

    @classmethod
    def load(cls, path: Path) -> "Triage":
        if not path.exists():
            return cls([], path)
        data = load_json(path, {})
        if not isinstance(data, dict):
            raise GostError(f"{path}: ожидается JSON-объект")
        today = dt.date.fromisoformat(today_iso())
        entries: list[Entry] = []
        for index, raw in enumerate(data.get("sast") or []):
            entries.append(_entry("sast", index, raw, SAST_VERDICTS, today))
        for index, raw in enumerate(data.get("secrets") or []):
            entries.append(_entry("secret", index, raw, SECRET_VERDICTS, today))
        for index, raw in enumerate(data.get("dependencies") or []):
            entries.append(_entry("dependency", index, raw, DEP_VERDICTS, today))
        return cls(entries, path)

    def _match(self, kind: str, predicate, today: dt.date) -> tuple[Entry | None, list[Entry]]:
        expired: list[Entry] = []
        for entry in self.entries:
            if entry.kind != kind or not predicate(entry):
                continue
            if entry.expired(today):
                expired.append(entry)
                continue
            return entry, expired
        return None, expired

    def sast(self, rule: str, path: str, line: int | None, today: dt.date | None = None):
        today = today or dt.date.fromisoformat(today_iso())

        def predicate(entry: Entry) -> bool:
            if not fnmatchcase(rule, entry.rule) or not fnmatchcase(path, entry.path):
                return False
            return entry.line is None or entry.line == line

        return self._match("sast", predicate, today)

    def secret(self, rule: str, path: str, fingerprint: str, today: dt.date | None = None):
        today = today or dt.date.fromisoformat(today_iso())

        def predicate(entry: Entry) -> bool:
            return (
                fnmatchcase(rule, entry.rule)
                and fnmatchcase(path, entry.path)
                and fnmatchcase(fingerprint, entry.fingerprint)
            )

        return self._match("secret", predicate, today)

    def dependency(self, ids: list[str], package: str, today: dt.date | None = None):
        today = today or dt.date.fromisoformat(today_iso())

        def predicate(entry: Entry) -> bool:
            return bool(set(ids) & set(entry.ids)) and fnmatchcase(package, entry.package)

        return self._match("dependency", predicate, today)

    def to_dict(self) -> dict[str, Any]:
        return {
            "sast": [e.to_dict() for e in self.entries if e.kind == "sast"],
            "secrets": [e.to_dict() for e in self.entries if e.kind == "secret"],
            "dependencies": [e.to_dict() for e in self.entries if e.kind == "dependency"],
        }


def empty_triage() -> dict[str, Any]:
    return {"sast": [], "secrets": [], "dependencies": []}
