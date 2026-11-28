"""Контроль целостности исходного кода и сведений о версии."""

from __future__ import annotations

import subprocess
from pathlib import Path
from typing import Any

from .util import sha256_bytes

BAD_SIGNATURES = {"B", "R", "X", "Y", "E"}


def _git(root: Path, args: list[str], timeout: int = 120) -> subprocess.CompletedProcess:
    try:
        return subprocess.run(
            ["git", "-C", str(root), *args],
            capture_output=True,
            timeout=timeout,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return subprocess.CompletedProcess(["git"], 127, b"", str(exc).encode())


def collect(root: Path, cfg: dict) -> dict[str, Any]:
    settings = cfg.get("source", {})
    result: dict[str, Any] = {
        "available": False,
        "clean": None,
        "head": "",
        "tree": "",
        "archive_sha256": "",
        "tag": "",
        "signature": "",
        "signature_class": "",
        "state_5_4_3_3": "N",
        "state_5_14_3_3": "N",
        "problems": [],
        "note": "",
    }
    check = _git(root, ["rev-parse", "--is-inside-work-tree"])
    if check.returncode != 0 or check.stdout.strip() != b"true":
        result["note"] = "нет репозитория git"
        return result
    result["available"] = True
    status = _git(root, ["status", "--porcelain=v1", "--untracked-files=all"])
    changes = status.stdout.decode("utf-8", "replace").splitlines() if status.returncode == 0 else []
    result["clean"] = not changes
    result["changes"] = changes[:100]
    head = _git(root, ["rev-parse", "HEAD"]).stdout.decode("utf-8", "replace").strip()
    tree = _git(root, ["rev-parse", "HEAD^{tree}"]).stdout.decode("utf-8", "replace").strip()
    result["head"] = head
    result["tree"] = tree
    archive = _git(root, ["archive", "--format=tar", "HEAD"], timeout=300)
    if archive.returncode == 0:
        result["archive_sha256"] = sha256_bytes(archive.stdout)
    tags = _git(root, ["tag", "--points-at", "HEAD"]).stdout.decode("utf-8", "replace").split()
    result["tag"] = tags[0] if tags else ""
    signature = _git(root, ["log", "-1", "--format=%G?"]).stdout.decode("utf-8", "replace").strip()
    result["signature"] = signature
    result["signature_class"] = {
        "G": "valid",
        "U": "valid",
        "N": "unsigned",
        "B": "invalid",
        "R": "revoked",
        "X": "expired",
        "Y": "expired",
        "E": "unknown",
    }.get(signature, "unknown")
    result["state_5_4_3_3"] = "P" if head else "N"
    problems: list[str] = []
    if changes and settings.get("requireClean", True):
        problems.append(f"рабочее дерево отличается от коммита ({len(changes)} путей)")
    if signature in BAD_SIGNATURES:
        problems.append(f"недействительная подпись коммита ({signature})")
    if settings.get("requireSignedTags") and result["tag"]:
        verify = _git(root, ["tag", "-v", result["tag"]], timeout=120)
        result["tag_verified"] = verify.returncode == 0
        if verify.returncode != 0:
            problems.append(f"подпись тега {result['tag']} не проверена")
    result["problems"] = problems
    result["state_5_14_3_3"] = "F" if problems else "P"
    result["note"] = (
        f"коммит {head[:12]}, дерево {tree[:12]}, тег {result['tag'] or '—'}, "
        f"подпись {result['signature_class']}, рабочее дерево {'чисто' if not changes else 'изменено'}"
    )
    return result
