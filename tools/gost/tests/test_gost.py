"""Тесты gost-gate: модель, состояния P/N/F, разметка, проверки, шлюз."""

from __future__ import annotations

import copy
import datetime as dt
import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

TOOL_DIR = Path(__file__).resolve().parents[1]
TOOLKIT_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(TOOL_DIR))

import gost  # noqa: E402
from gostlib import deps as deps_mod  # noqa: E402
from gostlib import sast as sast_mod  # noqa: E402
from gostlib import sbom as sbom_mod  # noqa: E402
from gostlib import secrets as secrets_mod  # noqa: E402
from gostlib.config import DEFAULTS, validate_config  # noqa: E402
from gostlib.model import Model, empty_manifest  # noqa: E402
from gostlib.triage import Entry, Triage  # noqa: E402
from gostlib.util import (  # noqa: E402
    GostError,
    ensure_within,
    iter_files,
    sha256_text,
)


def _future(days: int = 30) -> str:
    return (dt.date.today() + dt.timedelta(days=days)).isoformat()


def _past(days: int = 1) -> str:
    return (dt.date.today() - dt.timedelta(days=days)).isoformat()


def _aws_key() -> str:
    return "AKIA" + "A" * 16


def _private_key() -> str:
    return "-----BEGIN " + "RSA PRIVATE KEY-----"


class TempProject(unittest.TestCase):
    def setUp(self) -> None:
        self.root = Path(tempfile.mkdtemp(prefix="gost-test-"))
        self.addCleanup(shutil.rmtree, self.root, ignore_errors=True)

    def init_project(self, *extra: str) -> int:
        return gost.main(
            [
                "--root",
                str(self.root),
                "init",
                "--project",
                "Test Project",
                "--owner",
                "Tester",
                *extra,
            ]
        )

    def write(self, relative: str, text: str) -> Path:
        path = self.root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8", newline="\n")
        return path


class ModelTests(unittest.TestCase):
    def test_stats_and_validation(self) -> None:
        model = Model.load(TOOLKIT_ROOT)
        stats = model.stats()
        self.assertEqual(stats["processes"], 25)
        self.assertEqual(stats["requirements"], 118)
        self.assertEqual(stats["artifacts"], 98)
        self.assertEqual(stats["mandatory"], 110)
        self.assertIn("5.20.3.4", model.artifact)
        self.assertIn("A.1.3.1", model.artifact)
        self.assertGreater(stats["edges"], 0)

    def test_p_n_f_and_exclusion(self) -> None:
        model = Model.load(TOOLKIT_ROOT)
        manifest = empty_manifest("test")
        manifest["artifacts"] = {aid: {"state": "P"} for aid in model.artifact}
        report = model.evaluate(manifest)
        self.assertEqual(report.overall, "confirmed")
        self.assertEqual(report.counts.get("confirmed"), 25)

        manifest["artifacts"]["5.1.3.1"]["state"] = "N"
        report = model.evaluate(manifest)
        self.assertEqual(report.overall, "missing")
        first = next(p for p in report.processes if p.id == "5.1")
        self.assertEqual(first.status, "missing")
        self.assertIn("5.1.3.1", first.missing)

        manifest["artifacts"]["5.1.3.1"]["state"] = "F"
        report = model.evaluate(manifest)
        self.assertEqual(report.overall, "refuted")
        first = next(p for p in report.processes if p.id == "5.1")
        self.assertEqual(first.status, "refuted")
        self.assertIn("5.1.3.1", first.refuted)

        manifest["artifacts"]["5.1.3.1"]["state"] = "P"
        report = model.evaluate(manifest, excluded=["5.1"])
        first = next(p for p in report.processes if p.id == "5.1")
        self.assertEqual(first.status, "excluded")
        self.assertEqual(report.overall, "confirmed")

    def test_cross_process_impact(self) -> None:
        model = Model.load(TOOLKIT_ROOT)
        manifest = empty_manifest("test")
        manifest["artifacts"] = {aid: {"state": "P"} for aid in model.artifact}
        manifest["artifacts"]["5.6.3.2"]["state"] = "N"
        report = model.evaluate(manifest)
        impacts = {(item.requirement, item.artifact, item.state) for item in report.impacts}
        self.assertIn(("5.7.2.1", "5.6.3.2", "N"), impacts)

    def test_invalid_state_rejected(self) -> None:
        model = Model.load(TOOLKIT_ROOT)
        manifest = empty_manifest("test")
        manifest["artifacts"] = {"5.1.3.1": {"state": "X"}}
        with self.assertRaises(GostError):
            model.evaluate(manifest)

    def test_unknown_artifact_rejected(self) -> None:
        model = Model.load(TOOLKIT_ROOT)
        manifest = empty_manifest("test")
        manifest["artifacts"] = {"5.99.3.1": {"state": "P"}}
        with self.assertRaises(GostError):
            model.evaluate(manifest)


class TriageTests(unittest.TestCase):
    def test_valid_entry_and_expired_entry(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "triage.json"
            path.write_text(
                json.dumps(
                    {
                        "sast": [
                            {
                                "rule": "py-eval",
                                "path": "a.py",
                                "verdict": "false_positive",
                                "reason": "тестовый ввод",
                                "until": _future(),
                            },
                            {
                                "rule": "py-exec",
                                "path": "b.py",
                                "verdict": "accepted",
                                "reason": "ограниченный ввод",
                                "until": _past(),
                            },
                        ]
                    },
                    ensure_ascii=False,
                ),
                encoding="utf-8",
            )
            triage = Triage.load(path)
            self.assertEqual(len(triage.entries), 2)
            entry, expired = triage.sast("py-eval", "a.py", 1)
            self.assertIsNotNone(entry)
            self.assertEqual(entry.verdict, "false_positive")
            self.assertEqual(expired, [])
            entry, expired = triage.sast("py-exec", "b.py", 1)
            self.assertIsNone(entry)
            self.assertEqual(len(expired), 1)
            self.assertEqual(expired[0].verdict, "accepted")

    def test_requires_until_for_non_confirmed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "triage.json"
            path.write_text(
                json.dumps({"sast": [{"rule": "py-eval", "path": "a.py", "verdict": "accepted", "reason": "x"}]}),
                encoding="utf-8",
            )
            with self.assertRaises(GostError):
                Triage.load(path)

    def test_too_far_until_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "triage.json"
            path.write_text(
                json.dumps(
                    {
                        "sast": [
                            {
                                "rule": "py-eval",
                                "path": "a.py",
                                "verdict": "accepted",
                                "reason": "x",
                                "until": _future(500),
                            }
                        ]
                    }
                ),
                encoding="utf-8",
            )
            with self.assertRaises(GostError):
                Triage.load(path)

    def test_false_positive_suppresses_sast(self) -> None:
        text = "ev" + "al(value)"
        triage = Triage(
            [
                Entry(
                    "sast",
                    "false_positive",
                    "проверено",
                    rule="py-eval",
                    path="a.py",
                    until=dt.date.today() + dt.timedelta(days=10),
                )
            ]
        )
        findings, expired = sast_mod.scan_text(text, "a.py", ".py", triage)
        self.assertEqual(findings, [])
        self.assertEqual(expired, [])


class SecretTests(unittest.TestCase):
    def test_aws_and_private_key_are_detected_and_redacted(self) -> None:
        text = f"key = {_aws_key()}\n{_private_key()}\n"
        findings, suppressed, expired = secrets_mod.scan_text(text, "a.py", 3.5, Triage([]))
        rules = {item.rule for item in findings}
        self.assertIn("aws-access-key", rules)
        self.assertIn("private-key", rules)
        self.assertEqual(suppressed, [])
        self.assertEqual(expired, [])
        for item in findings:
            self.assertNotIn(_aws_key(), item.preview)

    def test_generic_assignment(self) -> None:
        text = "pass" + "word = \"" + "Q7v!m2Lp#9Rt" + "\"\n"
        findings, _, _ = secrets_mod.scan_text(text, "a.py", 3.0, Triage([]))
        self.assertTrue(any(item.rule == "generic-assignment" for item in findings))

    def test_triage_suppresses_secret(self) -> None:
        text = "key = " + _aws_key() + "\n"
        findings, _, _ = secrets_mod.scan_text(text, "a.py", 3.5, Triage([]))
        fingerprint = findings[0].fingerprint
        triage = Triage(
            [
                Entry(
                    "secret",
                    "false_positive",
                    "тестовое значение",
                    rule="aws-access-key",
                    path="a.py",
                    fingerprint=fingerprint,
                    until=dt.date.today() + dt.timedelta(days=10),
                )
            ]
        )
        findings, suppressed, _ = secrets_mod.scan_text(text, "a.py", 3.5, triage)
        self.assertEqual(findings, [])
        self.assertEqual(len(suppressed), 1)


class SastTests(unittest.TestCase):
    def test_eval_and_shell(self) -> None:
        text = "ev" + "al(user_input)\n" + "run(shell" + "=True)\n"
        findings, expired = sast_mod.scan_text(text, "a.py", ".py", Triage([]))
        rules = {item.rule for item in findings}
        self.assertIn("py-eval", rules)
        self.assertIn("py-shell-true", rules)
        self.assertEqual(expired, [])

    def test_js_child_process(self) -> None:
        text = "child_process." + "ex" + "ec(" + "cmd)\n"
        findings, _ = sast_mod.scan_text(text, "a.js", ".js", Triage([]))
        self.assertTrue(any(item.rule == "js-child-exec" for item in findings))


class DependencyTests(TempProject):
    def test_inventory_and_unpinned(self) -> None:
        self.write("requirements.txt", "requests==2.31.0\nflask>=2.0\n")
        cfg = copy.deepcopy(DEFAULTS)
        data = deps_mod.inventory(self.root, cfg)
        names = {item["name"] for item in data["components"]}
        self.assertIn("requests", names)
        self.assertIn("flask", names)
        issues = [item for item in data["issues"] if item.kind == "unpinned-dependency"]
        self.assertTrue(any(item.package == "flask" for item in issues))

    def test_workflow_action_pinning(self) -> None:
        sha = "a" * 40
        self.write(
            ".github/workflows/ci.yml",
            "jobs:\n  test:\n    steps:\n"
            "      - uses: actions/checkout@v4\n"
            f"      - uses: actions/setup-python@{sha}\n",
        )
        cfg = copy.deepcopy(DEFAULTS)
        data = deps_mod.inventory(self.root, cfg)
        issues = [item for item in data["issues"] if item.kind == "unpinned-action"]
        self.assertEqual(len(issues), 1)
        self.assertIn("actions/checkout", issues[0].package)

    def test_pyproject(self) -> None:
        self.write(
            "pyproject.toml",
            "[project]\nname = \"demo\"\nversion = \"0.1.0\"\n"
            "dependencies = [\"requests==2.31.0\", \"click>=8\"]\n",
        )
        cfg = copy.deepcopy(DEFAULTS)
        data = deps_mod.inventory(self.root, cfg)
        names = {item["name"] for item in data["components"]}
        self.assertIn("requests", names)
        self.assertIn("click", names)


class SbomTests(TempProject):
    def test_build_and_validate(self) -> None:
        cfg = copy.deepcopy(DEFAULTS)
        cfg["project"]["name"] = "Demo"
        cfg["project"]["version"] = "1.2.3"
        components = [
            {
                "name": "requests",
                "version": "2.31.0",
                "ecosystem": "pypi",
                "purl": "pkg:pypi/requests@2.31.0",
                "direct": True,
            }
        ]
        data, warnings = sbom_mod.build(self.root, cfg, components)
        self.assertEqual(data["specVersion"], "1.6")
        self.assertEqual(sbom_mod.validate(data), [])
        properties = {item["name"] for item in data["components"][0]["properties"]}
        self.assertIn("GOST:attack_surface", properties)
        self.assertIn("GOST:security_function", properties)
        self.assertIn("GOST:source_langs", properties)
        self.assertTrue(any("vcs" in item for item in warnings))

        cfg["sbom"]["components"] = {
            "pkg:pypi/requests@2.31.0": {
                "vcs": "https://github.com/psf/requests",
                "provided_by": "PyPI",
            }
        }
        data, warnings = sbom_mod.build(self.root, cfg, components)
        self.assertEqual(warnings, [])
        self.assertIn("externalReferences", data["components"][0])

    def test_invalid_purl_rejected(self) -> None:
        data = {"bomFormat": "CycloneDX", "specVersion": "1.6", "components": [{"name": "x", "version": "1"}]}
        self.assertTrue(sbom_mod.validate(data))

    def test_build_is_reproducible(self) -> None:
        cfg = copy.deepcopy(DEFAULTS)
        cfg["project"]["name"] = "Demo"
        cfg["project"]["version"] = "1.2.3"
        components = [
            {
                "name": "requests",
                "version": "2.31.0",
                "ecosystem": "pypi",
                "purl": "pkg:pypi/requests@2.31.0",
                "direct": True,
            }
        ]
        first, _ = sbom_mod.build(self.root, cfg, components)
        second, _ = sbom_mod.build(self.root, cfg, components)
        self.assertEqual(first, second)
        self.assertNotIn("timestamp", first["metadata"])

    def test_hashes_exclude_reports(self) -> None:
        self.write("src/a.py", "print(1)\n")
        self.write(".gost/reports/run/report.json", "{}\n")
        cfg = copy.deepcopy(DEFAULTS)
        result = sbom_mod.write_hashes(self.root, cfg)
        text = (self.root / "docs/security/SHA256SUMS").read_text(encoding="utf-8")
        self.assertIn("src/a.py", text)
        self.assertNotIn(".gost/reports", text)
        self.assertEqual(result["files"], 1)
        self.assertEqual(result["sha256"], sha256_text(text))

    def test_iter_files_prefix_exclusion(self) -> None:
        self.write("src/a.py", "print(1)\n")
        self.write(".gost/reports/run/report.json", "{}\n")
        files = [p.relative_to(self.root).as_posix() for p in iter_files(self.root, exclude_dirs=[".gost/reports"])]
        self.assertIn("src/a.py", files)
        self.assertNotIn(".gost/reports/run/report.json", files)


class ConfigAndPathTests(TempProject):
    def test_invalid_profile(self) -> None:
        cfg = copy.deepcopy(DEFAULTS)
        cfg["project"]["profile"] = "PX"
        with self.assertRaises(GostError):
            validate_config(cfg)

    def test_exclusion_requires_reason(self) -> None:
        cfg = copy.deepcopy(DEFAULTS)
        cfg["scope"]["exclude"] = [{"process": "5.1"}]
        with self.assertRaises(GostError):
            validate_config(cfg)

    def test_ensure_within(self) -> None:
        inside = ensure_within(self.root, self.root / "a" / "b.txt")
        self.assertTrue(str(inside).endswith("b.txt"))
        with self.assertRaises(GostError):
            ensure_within(self.root, self.root.parent / "outside.txt")


class GateTests(TempProject):
    def test_init_and_gate_pass(self) -> None:
        self.assertEqual(self.init_project(), 0)
        self.assertTrue((self.root / "SECURITY.md").is_file())
        self.assertTrue((self.root / "docs/security/ORG-POLICIES.md").is_file())
        result = gost.gate_mod.run(self.root)
        self.assertTrue(result["ok"], result["blockers"])
        self.assertIn("report.md", result["report_paths"]["markdown"])
        self.assertTrue((self.root / result["report_paths"]["markdown"]).is_file())
        self.assertTrue((self.root / "docs/security/SBOM.json").is_file())
        self.assertTrue((self.root / "docs/security/SHA256SUMS").is_file())

    def test_secret_blocks_gate(self) -> None:
        self.assertEqual(self.init_project(), 0)
        self.write("src/config.py", "key = " + _aws_key() + "\n")
        result = gost.gate_mod.run(self.root)
        self.assertFalse(result["ok"])
        self.assertTrue(any("секрет" in item.lower() for item in result["blockers"]))

    def test_expired_triage_blocks_gate(self) -> None:
        self.assertEqual(self.init_project(), 0)
        self.write("bad.py", "ev" + "al(value)\n")
        triage = {
            "sast": [
                {
                    "rule": "py-eval",
                    "path": "bad.py",
                    "verdict": "false_positive",
                    "reason": "старое решение",
                    "until": _past(),
                }
            ]
        }
        (self.root / ".gost/triage.json").write_text(json.dumps(triage), encoding="utf-8")
        result = gost.gate_mod.run(self.root)
        self.assertFalse(result["ok"])
        self.assertTrue(any("Истекло решение" in item for item in result["blockers"]))

    def test_release_and_verify(self) -> None:
        self.assertEqual(self.init_project(), 0)
        result = gost.gate_mod.run(self.root, release="1.0.0")
        self.assertTrue(result["ok"], result["blockers"])
        release_path = self.root / result["release"]["path"]
        self.assertTrue(release_path.is_file())
        self.assertIn("1.0.0", release_path.read_text(encoding="utf-8"))
        code = gost.main(["--root", str(self.root), "verify"])
        self.assertEqual(code, 0)

    def test_path_traversal_session_rejected(self) -> None:
        self.assertEqual(self.init_project(), 0)
        with self.assertRaises(GostError):
            gost.gate_mod.run(self.root, session="../outside.md")

    def test_init_is_idempotent(self) -> None:
        self.assertEqual(self.init_project(), 0)
        first = (self.root / "SECURITY.md").read_text(encoding="utf-8")
        self.assertEqual(self.init_project(), 0)
        second = (self.root / "SECURITY.md").read_text(encoding="utf-8")
        self.assertEqual(first, second)


class CliTests(TempProject):
    def test_doctor_and_model(self) -> None:
        self.assertEqual(self.init_project(), 0)
        self.assertEqual(gost.main(["--root", str(self.root), "doctor"]), 0)
        self.assertEqual(gost.main(["--root", str(self.root), "model"]), 0)
        self.assertEqual(gost.main(["--root", str(self.root), "triage", "check"]), 0)

    def test_session_new(self) -> None:
        self.assertEqual(self.init_project(), 0)
        code = gost.main(
            ["--root", str(self.root), "session", "new", "--title", "Проверка зависимостей"]
        )
        self.assertEqual(code, 0)
        cards = list((self.root / "docs/security/sessions").glob("*.md"))
        self.assertTrue(any("Проверка-зависимостей" in path.name or "проверка" in path.name.lower() for path in cards))


if __name__ == "__main__":
    unittest.main()
