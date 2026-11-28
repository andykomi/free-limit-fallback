"""Общие безопасные утилиты: пути, хэши, чтение файлов, редактирование секретов."""

from __future__ import annotations

import fnmatch
import hashlib
import json
import math
import os
import re
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Iterator


class GostError(RuntimeError):
    """Ожидаемая ошибка инструмента (не трассировка для пользователя)."""


def utc_now() -> str:
    """Текущее время в UTC в формате ISO 8601."""
    return (
        datetime.now(timezone.utc)
        .replace(microsecond=0)
        .isoformat()
        .replace("+00:00", "Z")
    )


def today_iso() -> str:
    """Текущая дата UTC в формате YYYY-MM-DD."""
    return datetime.now(timezone.utc).date().isoformat()


def sha256_bytes(data: bytes) -> str:
    """SHA-256 для байтовой строки."""
    return hashlib.sha256(data).hexdigest()


def sha256_text(text: str) -> str:
    """SHA-256 для текста в UTF-8."""
    return sha256_bytes(text.encode("utf-8", errors="replace"))


def sha256_file(path: Path, chunk_size: int = 1024 * 1024) -> str:
    """Потоковый SHA-256 файла."""
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while True:
            chunk = handle.read(chunk_size)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def shannon_entropy(value: str) -> float:
    """Энтропия Шеннона на символ (бит)."""
    if not value:
        return 0.0
    counts: dict[str, int] = {}
    for char in value:
        counts[char] = counts.get(char, 0) + 1
    length = len(value)
    return -sum((count / length) * math.log2(count / length) for count in counts.values())


def is_probably_binary(path: Path) -> bool:
    """Эвристика: NUL-байт в первых 8 КиБ."""
    try:
        with path.open("rb") as handle:
            return b"\x00" in handle.read(8192)
    except OSError:
        return True


def read_text(path: Path, max_bytes: int = 2_000_000) -> str | None:
    """Читает текст с ограничением размера; None, если файл слишком велик/нечитаем."""
    try:
        if path.stat().st_size > max_bytes:
            return None
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None


def redact(value: str, keep: int = 4) -> str:
    """Скрывает значение, оставляя только безопасный префикс и длину."""
    if len(value) <= keep:
        return "*" * len(value)
    return f"{value[:keep]}…(len={len(value)})"


def redact_with_patterns(text: str, patterns: Iterable[re.Pattern[str]]) -> str:
    """Заменяет совпадения секретов на маркер, чтобы не писать их в отчёты."""
    result = text
    for pattern in patterns:
        result = pattern.sub("[REDACTED]", result)
    return result


def ensure_within(root: Path, target: Path) -> Path:
    """Не позволяет выйти за пределы корня проекта (защита от path traversal)."""
    resolved_root = root.resolve()
    resolved_target = target.resolve()
    if resolved_target != resolved_root and resolved_root not in resolved_target.parents:
        raise GostError(f"Путь выходит за пределы проекта: {target}")
    return resolved_target


def safe_slug(value: str, fallback: str = "project", limit: int = 48) -> str:
    """Безопасный идентификатор из произвольной строки.

    Разрешены буквы Unicode (кириллица), цифры, дефис и подчёркивание: имена
    карточек сессий должны оставаться читаемыми, но не содержать разделителей
    пути и служебных символов.
    """
    slug = re.sub(r"[^\w]+", "-", value.lower(), flags=re.UNICODE).strip("-_")
    return (slug[:limit].strip("-_") or fallback)


def safe_version(value: str) -> str:
    """Безопасное имя версии для файла релиза."""
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "-", value).strip("-.")
    if not cleaned:
        raise GostError("Некорректная версия релиза")
    return cleaned[:64]


def load_json(path: Path, default: Any) -> Any:
    """Читает JSON; при ошибке возвращает default (и не падает)."""
    try:
        with path.open("r", encoding="utf-8") as handle:
            return json.load(handle)
    except (OSError, ValueError):
        return default


def atomic_write_text(path: Path, text: str) -> None:
    """Атомарная запись текста: временный файл в том же каталоге + replace."""
    path.parent.mkdir(parents=True, exist_ok=True)
    handle = tempfile.NamedTemporaryFile(
        mode="w",
        encoding="utf-8",
        newline="\n",
        dir=str(path.parent),
        prefix=f".{path.name}.",
        suffix=".tmp",
        delete=False,
    )
    try:
        with handle:
            handle.write(text)
        os.replace(handle.name, path)
    finally:
        if os.path.exists(handle.name):
            os.unlink(handle.name)


def write_json(path: Path, data: Any) -> None:
    """Атомарная запись JSON с UTF-8 и читаемым форматированием."""
    atomic_write_text(path, json.dumps(data, ensure_ascii=False, indent=2) + "\n")


def iter_files(
    root: Path,
    exclude_dirs: Iterable[str] = (),
    exclude_globs: Iterable[str] = (),
) -> Iterator[Path]:
    """Детерминированный обход файлов без символических ссылок.

    ``exclude_dirs`` принимает как имена каталогов (``node_modules``), так и
    относительные префиксы (``.gost/reports``). Префиксы важны: без них
    сгенерированные отчёты попадали бы в собственное сканирование и хэши.
    """
    excluded = [
        name.strip("/\\").replace("\\", "/").lower()
        for name in exclude_dirs
        if name
    ]
    excluded_names = {name for name in excluded if "/" not in name}
    excluded_prefixes = tuple(name for name in excluded if "/" in name)
    globs = tuple(pattern.replace("\\", "/") for pattern in exclude_globs if pattern)
    root = root.resolve()

    for current, dirnames, filenames in os.walk(root, followlinks=False):
        current_path = Path(current)
        try:
            rel_dir = current_path.relative_to(root).as_posix().lower()
        except ValueError:
            rel_dir = ""
        kept: list[str] = []
        for name in sorted(dirnames):
            child = current_path / name
            if child.is_symlink() or name.lower() in excluded_names:
                continue
            rel_child = name.lower() if rel_dir in ("", ".") else f"{rel_dir}/{name.lower()}"
            if any(
                rel_child == prefix or rel_child.startswith(prefix + "/")
                for prefix in excluded_prefixes
            ):
                continue
            kept.append(name)
        dirnames[:] = kept
        for name in sorted(filenames):
            path = current_path / name
            if path.is_symlink():
                continue
            try:
                rel = path.relative_to(root).as_posix()
            except ValueError:
                continue
            if any(fnmatch.fnmatch(rel, pattern) for pattern in globs):
                continue
            yield path


def relative(root: Path, path: Path) -> str:
    """Относительный POSIX-путь для отчётов."""
    try:
        return path.resolve().relative_to(root.resolve()).as_posix()
    except ValueError:
        return path.as_posix()


def truncate(text: str, limit: int = 4000) -> str:
    """Ограничивает объём текста в отчёте."""
    if len(text) <= limit:
        return text
    return text[:limit] + f"\n… (обрезано, всего {len(text)} символов)"
