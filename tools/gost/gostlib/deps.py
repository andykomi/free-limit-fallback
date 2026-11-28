"""Инвентаризация зависимостей, проверка закрепления версий и онлайн-аудит (опционально)."""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import sys
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable
from urllib.parse import quote

from .config import severity_at_or_above
from .triage import Triage
from .util import GostError, iter_files, load_json, read_text, relative

REQ_RE = re.compile(
    r"^\s*([A-Za-z0-9_.-]+)(?:\[[^\]]+\])?\s*(==|>=|<=|~=|!=|>|<)?\s*([^;\s]+)?"
)
ACTION_RE = re.compile(r"^\s*(?:-\s*)?uses:\s*([^@\s]+)@(\S+)")
PINNED_SHA = re.compile(r"^[0-9a-f]{40}$")
EXACT_SEMVER = re.compile(r"^\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?$")


@dataclass
class Component:
    name: str
    version: str
    ecosystem: str
    specifier: str = ""
    direct: bool = True
    pinned: bool = False
    source: str = ""

    @property
    def purl(self) -> str:
        if self.ecosystem == "pypi":
            name = self.name.lower().replace("_", "-")
        elif self.ecosystem == "npm":
            name = quote(self.name, safe="/")
        else:
            name = quote(self.name, safe="/")
        return f"pkg:{self.ecosystem}/{name}@{self.version or 'unknown'}"

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "version": self.version,
            "ecosystem": self.ecosystem,
            "specifier": self.specifier,
            "direct": self.direct,
            "pinned": self.pinned,
            "purl": self.purl,
            "source": self.source,
        }


@dataclass
class DepIssue:
    kind: str
    severity: str
    path: str
    message: str
    package: str = ""
    ids: tuple[str, ...] = ()
    line: int = 0
    verdict: str = "untriaged"
    reason: str = ""
    owner: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "severity": self.severity,
            "path": self.path,
            "line": self.line,
            "package": self.package,
            "ids": list(self.ids),
            "message": self.message,
            "verdict": self.verdict,
            "reason": self.reason,
            "owner": self.owner,
        }


def _requirement(line: str, ecosystem: str, source: str) -> Component | None:
    clean = line.split("#", 1)[0].strip()
    if not clean or clean.startswith("-"):
        return None
    match = REQ_RE.match(clean)
    if not match:
        return None
    name, operator, version = match.group(1), match.group(2) or "", match.group(3) or ""
    pinned = operator == "==" and bool(version) and "*" not in version
    return Component(name, version or "unknown", ecosystem, f"{operator}{version}", True, pinned, source)


def parse_requirements(path: Path, root: Path, seen: set[Path] | None = None) -> list[Component]:
    seen = seen or set()
    resolved = path.resolve()
    root_resolved = root.resolve()
    if resolved in seen or (
        root_resolved not in resolved.parents and resolved != root_resolved
    ):
        return []
    seen.add(resolved)
    text = read_text(path, 1_000_000)
    if text is None:
        return []
    components: list[Component] = []
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith("-r ") or stripped.startswith("--requirement "):
            target = stripped.split(maxsplit=1)[1].strip()
            nested = (path.parent / target).resolve()
            if root.resolve() in nested.parents or nested == root.resolve():
                components.extend(parse_requirements(nested, root, seen))
            continue
        component = _requirement(line, "pypi", relative(root, path))
        if component:
            components.append(component)
    return components


def parse_pyproject(path: Path, root: Path) -> list[Component]:
    try:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError):
        return []
    components: list[Component] = []
    project = data.get("project") or {}
    for item in project.get("dependencies") or []:
        component = _requirement(str(item), "pypi", relative(root, path))
        if component:
            components.append(component)
    for group in (project.get("optional-dependencies") or {}).values():
        for item in group or []:
            component = _requirement(str(item), "pypi", relative(root, path))
            if component:
                components.append(component)
    poetry = (data.get("tool") or {}).get("poetry") or {}
    for name, value in (poetry.get("dependencies") or {}).items():
        if name.lower() == "python":
            continue
        if isinstance(value, dict):
            version = str(value.get("version", "unknown"))
        else:
            version = str(value)
        pinned = bool(EXACT_SEMVER.match(version.lstrip("=")))
        components.append(
            Component(name, version.lstrip("="), "pypi", version, True, pinned, relative(root, path))
        )
    return components


def parse_package_json(path: Path, root: Path) -> list[Component]:
    data = load_json(path, {})
    components: list[Component] = []
    for section in ("dependencies", "devDependencies", "optionalDependencies"):
        for name, spec in (data.get(section) or {}).items():
            version = str(spec)
            pinned = bool(EXACT_SEMVER.match(version))
            components.append(
                Component(name, version.lstrip("^~"), "npm", version, True, pinned, relative(root, path))
            )
    return components


def parse_package_lock(path: Path, root: Path) -> list[Component]:
    data = load_json(path, {})
    components: list[Component] = []
    for key, value in (data.get("packages") or {}).items():
        if not key or not isinstance(value, dict):
            continue
        name = value.get("name") or key.split("node_modules/")[-1]
        version = str(value.get("version", "unknown"))
        if not name:
            continue
        components.append(Component(str(name), version, "npm", version, False, version != "unknown", relative(root, path)))
    return components


def parse_go_mod(path: Path, root: Path) -> list[Component]:
    text = read_text(path, 1_000_000)
    if text is None:
        return []
    components: list[Component] = []
    in_block = False
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith("require ("):
            in_block = True
            continue
        if in_block and stripped == ")":
            in_block = False
            continue
        if stripped.startswith("require "):
            stripped = stripped[len("require ") :].strip()
        elif not in_block:
            continue
        parts = stripped.split()
        if len(parts) >= 2 and not parts[0].startswith("//"):
            components.append(Component(parts[0], parts[1].lstrip("v"), "golang", parts[1], True, True, relative(root, path)))
    return components


def parse_cargo_toml(path: Path, root: Path) -> list[Component]:
    try:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError):
        return []
    components: list[Component] = []
    for section in ("dependencies", "dev-dependencies", "build-dependencies"):
        for name, value in (data.get(section) or {}).items():
            if isinstance(value, dict):
                version = str(value.get("version", "unknown"))
            else:
                version = str(value)
            pinned = bool(EXACT_SEMVER.match(version.lstrip("=")))
            components.append(Component(name, version.lstrip("="), "cargo", version, True, pinned, relative(root, path)))
    return components


def parse_workflows(root: Path) -> list[DepIssue]:
    issues: list[DepIssue] = []
    for base in (root / ".github" / "workflows", root / ".gitverse" / "workflows"):
        if not base.is_dir():
            continue
        for path in sorted(base.glob("*.y*ml")):
            text = read_text(path, 1_000_000)
            if text is None:
                continue
            for number, line in enumerate(text.splitlines(), 1):
                match = ACTION_RE.match(line)
                if not match:
                    continue
                action, ref = match.group(1), match.group(2)
                if action.startswith("./") or action.startswith("docker://"):
                    continue
                if not PINNED_SHA.match(ref):
                    issues.append(
                        DepIssue(
                            "unpinned-action",
                            "high",
                            relative(root, path),
                            f"action {action}@{ref} не закреплён полным SHA коммита",
                            action,
                            line=number,
                        )
                    )
    return issues


def inventory(root: Path, cfg: dict) -> dict[str, Any]:
    components: list[Component] = []
    files: list[str] = []
    for path in iter_files(root, exclude_dirs=cfg.get("excludeDirs", []), exclude_globs=cfg.get("excludeGlobs", [])):
        name = path.name.lower()
        if name.startswith("requirements") and name.endswith(".txt"):
            files.append(relative(root, path))
            components.extend(parse_requirements(path, root))
        elif name == "pyproject.toml":
            files.append(relative(root, path))
            components.extend(parse_pyproject(path, root))
        elif name == "package.json":
            files.append(relative(root, path))
            components.extend(parse_package_json(path, root))
        elif name == "package-lock.json":
            files.append(relative(root, path))
            components.extend(parse_package_lock(path, root))
        elif name == "go.mod":
            files.append(relative(root, path))
            components.extend(parse_go_mod(path, root))
        elif name == "cargo.toml":
            files.append(relative(root, path))
            components.extend(parse_cargo_toml(path, root))
    unique: dict[str, Component] = {}
    for component in components:
        unique.setdefault(component.purl, component)
    issues = parse_workflows(root)
    if cfg.get("deps", {}).get("failOnUnpinned", True):
        for component in unique.values():
            if component.direct and not component.pinned:
                issues.append(
                    DepIssue(
                        "unpinned-dependency",
                        "medium",
                        component.source,
                        f"{component.name} не закреплён точной версией ({component.specifier or 'без версии'})",
                        component.name,
                    )
                )
    return {
        "components": [c.to_dict() for c in sorted(unique.values(), key=lambda x: (x.ecosystem, x.name))],
        "files": sorted(set(files)),
        "issues": issues,
    }


def _run(command: list[str], cwd: Path, timeout: int = 180) -> subprocess.CompletedProcess[str] | None:
    try:
        return subprocess.run(
            command,
            cwd=str(cwd),
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None


def online_audit(root: Path, cfg: dict, inventory_data: dict) -> list[DepIssue]:
    issues: list[DepIssue] = []
    pip_audit = shutil.which("pip-audit")
    requirements = [f for f in inventory_data.get("files", []) if Path(f).name.startswith("requirements")]
    if pip_audit and requirements:
        result = _run([pip_audit, "-r", requirements[0], "-f", "json"], root, 300)
        if result and result.stdout:
            try:
                data = json.loads(result.stdout)
            except ValueError:
                data = {}
            for item in data.get("dependencies", []) if isinstance(data, dict) else []:
                for vuln in item.get("vulns", []) or []:
                    issues.append(
                        DepIssue(
                            "vulnerability",
                            str(cfg.get("deps", {}).get("unknownSeverity", "high")),
                            requirements[0],
                            f"{vuln.get('id', 'CVE')} в {item.get('name', '')} "
                            f"(исправлено в {', '.join(vuln.get('fix_versions', []) or []) or 'нет'})",
                            str(item.get("name", "")),
                            (str(vuln.get("id", "")),),
                        )
                    )
    npm = shutil.which("npm")
    if npm and (root / "package-lock.json").exists():
        result = _run([npm, "audit", "--json", "--omit=dev"], root, 300)
        if result and result.stdout:
            try:
                data = json.loads(result.stdout)
            except ValueError:
                data = {}
            for name, item in (data.get("vulnerabilities") or {}).items():
                severity = str(item.get("severity", "high")).replace("moderate", "medium")
                via = item.get("via") or []
                ids = tuple(
                    str(v.get("cve") or v.get("url") or v.get("source", ""))
                    for v in via
                    if isinstance(v, dict)
                )
                issues.append(
                    DepIssue(
                        "vulnerability",
                        severity,
                        "package-lock.json",
                        f"{name}: {item.get('title', 'уязвимость')}",
                        name,
                        ids or (str(name),),
                    )
                )
    return issues


def apply_triage(issues: Iterable[DepIssue], triage: Triage) -> tuple[list[DepIssue], list[dict[str, Any]]]:
    kept: list[DepIssue] = []
    expired: list[dict[str, Any]] = []
    for issue in issues:
        if not issue.ids:
            kept.append(issue)
            continue
        entry, stale = triage.dependency(list(issue.ids), issue.package)
        for item in stale:
            expired.append({"kind": "dependency", **item.to_dict(), "package_found": issue.package})
        if entry is None:
            kept.append(issue)
        else:
            issue.verdict = entry.verdict
            issue.reason = entry.reason
            issue.owner = entry.owner
            if entry.verdict != "not_affected":
                kept.append(issue)
    return kept, expired


def scan(root: Path, cfg: dict, triage: Triage) -> dict[str, Any]:
    settings = cfg.get("deps", {})
    if not settings.get("enabled", True):
        return {"enabled": False, "components": [], "issues": [], "blocking": [], "expired": []}
    data = inventory(root, cfg)
    issues = list(data["issues"])
    if settings.get("online", False):
        issues.extend(online_audit(root, cfg, data))
    issues, expired = apply_triage(issues, triage)
    threshold = str(settings.get("failOn", "high"))
    blocking: list[DepIssue] = []
    for issue in issues:
        if issue.kind == "unpinned-action" and not settings.get("requirePinnedActions", True):
            continue
        if issue.kind == "unpinned-dependency" and not settings.get("failOnUnpinned", True):
            continue
        if issue.verdict == "confirmed":
            blocking.append(issue)
        elif issue.verdict == "untriaged" and severity_at_or_above(issue.severity, threshold):
            blocking.append(issue)
    return {
        "enabled": True,
        "components": data["components"],
        "files": data["files"],
        "issues": [i.to_dict() for i in issues],
        "blocking": [i.to_dict() for i in blocking],
        "expired": expired,
    }
