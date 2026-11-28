"""SBOM CycloneDX 1.6 с ГОСТ-свойствами и контрольные суммы артефактов."""

from __future__ import annotations

import json
import uuid
from pathlib import Path
from typing import Any

from .util import GostError, atomic_write_text, ensure_within, iter_files, sha256_file, sha256_text, write_json

PURL_LANG = {
    "pypi": "Python",
    "npm": "JavaScript",
    "golang": "Go",
    "cargo": "Rust",
    "maven": "Java",
    "nuget": "C#",
    "gem": "Ruby",
    "composer": "PHP",
}

ALLOWED_TRISTATE = ("yes", "indirect", "no")


def _component_config(component: dict, cfg: dict) -> dict:
    configured = cfg.get("sbom", {}).get("components") or {}
    purl = component.get("purl", "")
    name = component.get("name", "")
    ecosystem = component.get("ecosystem", "")
    result: dict[str, Any] = {}
    for key in (purl, f"{ecosystem}:{name}", name):
        value = configured.get(key)
        if isinstance(value, dict):
            result.update(value)
    return result


def _properties(component: dict, cfg: dict) -> tuple[list[dict[str, str]], list[str]]:
    warnings: list[str] = []
    defaults = cfg.get("sbom", {}).get("defaults") or {}
    custom = _component_config(component, cfg)
    attack = str(custom.get("attack_surface", defaults.get("attack_surface", "no")))
    security = str(custom.get("security_function", defaults.get("security_function", "no")))
    if attack not in ALLOWED_TRISTATE:
        warnings.append(f"{component.get('purl')}: attack_surface={attack!r}, ожидается yes/indirect/no")
        attack = "no"
    if security not in ALLOWED_TRISTATE:
        warnings.append(f"{component.get('purl')}: security_function={security!r}, ожидается yes/indirect/no")
        security = "no"
    properties = [
        {"name": "GOST:attack_surface", "value": attack},
        {"name": "GOST:security_function", "value": security},
    ]
    languages = custom.get("source_langs")
    if not languages:
        inferred = PURL_LANG.get(str(component.get("ecosystem", "")))
        languages = [inferred] if inferred else []
    for language in languages or []:
        properties.append({"name": "GOST:source_langs", "value": str(language)})
    provided_by = custom.get("provided_by")
    if provided_by:
        properties.append({"name": "GOST:provided_by", "value": str(provided_by)})
    if not languages and not provided_by:
        warnings.append(f"{component.get('purl')}: не определён язык исходного кода (GOST:source_langs)")
    return properties, warnings


def build(root: Path, cfg: dict, components: list[dict]) -> tuple[dict, list[str]]:
    warnings: list[str] = []
    project = cfg.get("project", {})
    name = str(project.get("name") or root.name or "project")
    version = str(project.get("version") or "0.0.0")
    items: list[dict[str, Any]] = []
    seen: set[str] = set()
    for component in components:
        purl = str(component.get("purl", ""))
        if not purl or purl in seen:
            continue
        seen.add(purl)
        properties, component_warnings = _properties(component, cfg)
        warnings.extend(component_warnings)
        custom = _component_config(component, cfg)
        item: dict[str, Any] = {
            "type": "library",
            "bom-ref": purl,
            "name": str(component.get("name", "")),
            "version": str(component.get("version") or "unknown"),
            "purl": purl,
            "scope": "required" if component.get("direct") else "optional",
            "properties": properties,
        }
        vcs = custom.get("vcs")
        if vcs:
            item["externalReferences"] = [{"type": "vcs", "url": str(vcs)}]
        elif not custom.get("provided_by"):
            warnings.append(f"{purl}: нет ссылки на исходный код (vcs) и не указан GOST:provided_by")
        items.append(item)
    body = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "metadata": {
            "tools": {
                "components": [
                    {"type": "application", "name": "gost-gate", "version": "1.0.0"}
                ]
            },
            "component": {
                "type": "application",
                "bom-ref": "application",
                "name": name,
                "version": version,
            },
            "properties": [{"name": "GOST:standard", "value": "ГОСТ Р 56939-2024"}],
        },
        "components": sorted(items, key=lambda x: x["purl"]),
    }
    # Отпечаток SBOM не зависит от времени запуска: серийный номер выводится
    # из содержимого, поэтому повторная сборка даёт идентичный файл.
    seed = sha256_text(json.dumps(body, ensure_ascii=False, sort_keys=True))
    sbom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{uuid.uuid5(uuid.NAMESPACE_OID, seed)}",
        "version": 1,
        "metadata": body["metadata"],
        "components": body["components"],
    }
    return sbom, warnings


def write(root: Path, cfg: dict, components: list[dict]) -> dict[str, Any]:
    settings = cfg.get("sbom", {})
    if not settings.get("enabled", True):
        return {"enabled": False, "path": "", "components": 0, "warnings": []}
    relative_path = str(settings.get("path", "docs/security/SBOM.json"))
    path = ensure_within(root, root / relative_path)
    sbom, warnings = build(root, cfg, components)
    write_json(path, sbom)
    return {
        "enabled": True,
        "path": relative_path,
        "sha256": sha256_file(path),
        "components": len(sbom["components"]),
        "warnings": warnings,
        "specVersion": sbom["specVersion"],
    }


def validate(sbom: dict) -> list[str]:
    errors: list[str] = []
    if sbom.get("bomFormat") != "CycloneDX":
        errors.append("bomFormat должен быть CycloneDX")
    if str(sbom.get("specVersion")) not in ("1.5", "1.6"):
        errors.append("specVersion должен быть 1.5 или 1.6")
    seen: set[str] = set()
    for item in sbom.get("components") or []:
        purl = str(item.get("purl", ""))
        if not purl.startswith("pkg:"):
            errors.append(f"компонент без корректного purl: {item.get('name')!r}")
        if purl in seen:
            errors.append(f"дубликат purl: {purl}")
        seen.add(purl)
        for field in ("name", "version"):
            if not str(item.get(field, "")).strip():
                errors.append(f"{purl}: пустое поле {field}")
    return errors


def write_hashes(root: Path, cfg: dict) -> dict[str, Any]:
    target = ensure_within(root, root / "docs/security/SHA256SUMS")
    exclude_dirs = set(cfg.get("excludeDirs", [])) | {
        ".gost/reports",
        ".gost/cache",
        ".git",
        "__pycache__",
        "dist",
        "build",
        "target",
    }
    lines: list[str] = []
    count = 0
    for path in iter_files(root, exclude_dirs=exclude_dirs, exclude_globs=cfg.get("excludeGlobs", [])):
        rel = path.relative_to(root).as_posix()
        if rel in ("docs/security/SHA256SUMS", "docs/security/SBOM.json"):
            continue
        try:
            digest = sha256_file(path)
        except OSError:
            continue
        lines.append(f"{digest}  {rel}")
        count += 1
    content = "\n".join(sorted(lines, key=lambda x: x.split("  ", 1)[1])) + "\n"
    atomic_write_text(target, content)
    return {
        "path": "docs/security/SHA256SUMS",
        "sha256": sha256_text(content),
        "files": count,
    }
