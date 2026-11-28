"""Static contract tests for the free-limit-fallback kit.

These tests do not start OpenCode. They verify the shipped artifacts: the
routes template, the plugin contract (both fallback directions), the setup
wizard's security controls, the verifier and the GOST evidence documents.
The end-to-end check with a real OpenCode binary lives in tests/e2e.
"""

from __future__ import annotations

import json
import os
import re
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def read_text(relative: str) -> str:
    with open(os.path.join(ROOT, relative), "r", encoding="utf-8") as handle:
        return handle.read()


def read_bytes(relative: str) -> bytes:
    with open(os.path.join(ROOT, relative), "rb") as handle:
        return handle.read()


class RoutesTemplateTest(unittest.TestCase):
    def test_template_is_valid_json(self) -> None:
        data = json.loads(read_text("free-limit-fallback.routes.json"))
        self.assertIsInstance(data, dict)
        self.assertIn("routes", data)
        self.assertIsInstance(data["routes"], dict)
        self.assertIsInstance(data.get("switchBack"), bool)

    def test_template_has_no_vendor_route(self) -> None:
        data = json.loads(read_text("free-limit-fallback.routes.json"))
        self.assertEqual(data["routes"], {})
        self.assertNotIn("aitunnel", read_text("free-limit-fallback.routes.json").lower())


class PluginContractTest(unittest.TestCase):
    def setUp(self) -> None:
        self.source = read_text("free-limit-fallback.ts")

    def test_no_builtin_provider_routes(self) -> None:
        self.assertIn("const DEFAULT_ROUTES: Record<string, Target> = {}", self.source)
        self.assertNotIn("aitunnel", self.source.lower())

    def test_both_directions_are_implemented(self) -> None:
        self.assertIn('hook("retry"', self.source)
        self.assertIn('hook("prompt"', self.source)
        self.assertIn("switchModel", self.source)
        self.assertIn("event.decision", self.source)
        self.assertIn("switch-back", self.source)
        self.assertIn("switchBackEnabled", self.source)

    def test_limit_detection_is_specific(self) -> None:
        # A bare "insufficient" must not treat an auth error as a quota error.
        self.assertIn("insufficient[_ ]?(quota|credit|balance|funds)", self.source)
        self.assertNotIn("exhaust|insufficient|429", self.source)

    def test_log_lines_are_sanitized(self) -> None:
        self.assertIn("MAX_LOG_LINE", self.source)
        self.assertIn(r"replace(/[\r\n\t]+/g", self.source)
        self.assertIn("SECRET_RE", self.source)

    def test_state_file_has_a_retention_limit(self) -> None:
        self.assertIn("RETRY_MAX_MS", self.source)
        self.assertIn("free-limit-fallback.state.json", self.source)


class SetupWizardTest(unittest.TestCase):
    def setUp(self) -> None:
        self.source = read_text("setup.ps1")

    def test_utf8_bom_for_windows_powershell(self) -> None:
        self.assertEqual(read_bytes("setup.ps1")[:3], b"\xef\xbb\xbf")

    def test_powershell_and_platform_floor(self) -> None:
        self.assertIn("#Requires -Version 5.1", self.source)
        self.assertIn("10240", self.source)

    def test_key_input_is_hidden_and_verified(self) -> None:
        self.assertIn("-AsSecureString", self.source)
        self.assertIn("Повторите ключ", self.source)

    def test_https_is_enforced(self) -> None:
        self.assertIn("Normalize-BaseUrl", self.source)
        self.assertIn("^https://", self.source)
        self.assertIn("127\\.0\\.0\\.1", self.source)

    def test_key_acl_is_set_before_write(self) -> None:
        acl = self.source.index("Set-KeyFileAcl $keyPath")
        write = self.source.index("[System.IO.File]::WriteAllText($keyPath")
        self.assertLess(acl, write)

    def test_backups_and_atomic_writes(self) -> None:
        self.assertIn("Backup-File", self.source)
        self.assertIn("Write-JsonFile", self.source)

    def test_both_directions_are_configured(self) -> None:
        self.assertIn("$enableSwitchBack", self.source)
        self.assertIn('$routes["switchBack"]', self.source)
        self.assertIn("NoSwitchBack", self.source)

    def test_self_test_is_isolated(self) -> None:
        self.assertIn("XDG_DATA_HOME", self.source)
        self.assertIn("XDG_STATE_HOME", self.source)
        self.assertIn("XDG_CACHE_HOME", self.source)

    def test_no_dangerous_constructs_or_machine_paths(self) -> None:
        self.assertNotIn("Invoke-Expression", self.source)
        self.assertNotIn("-ExecutionPolicy Bypass", self.source)
        self.assertNotRegex(self.source, r"[A-Za-z]:\\Users")
        self.assertNotIn("G:\\", self.source)


class InstallAndVerifyTest(unittest.TestCase):
    def test_installer_has_no_machine_paths(self) -> None:
        source = read_text("install.ps1")
        self.assertIn("free-limit-fallback.ts", source)
        self.assertNotIn("G:\\", source)
        self.assertNotRegex(source, r"[A-Za-z]:\\Users")

    def test_verifier_checks_hashes_and_paths(self) -> None:
        source = read_text("verify.ps1")
        self.assertIn("SHA256SUMS", source)
        self.assertIn("Get-FileHash", source)
        self.assertIn("GetFullPath", source)
        self.assertNotIn("Invoke-Expression", source)


class DocumentationTest(unittest.TestCase):
    REQUIRED = (
        "SECURITY.md",
        "docs/security/SECURITY-REQUIREMENTS.md",
        "docs/security/ARCHITECTURE.md",
        "docs/security/THREAT-MODEL.md",
        "docs/security/VULNERABILITY-REGISTER.md",
        "docs/security/TEST-REPORT.md",
        "docs/security/CODE-REVIEW.md",
        "docs/security/ORG-POLICIES.md",
    )

    def test_required_documents_exist_and_are_filled(self) -> None:
        markers = ("{{", "}}", "[ЗАПОЛНИТЬ]", "TODO:", "TBD")
        for relative in self.REQUIRED:
            with self.subTest(path=relative):
                text = read_text(relative)
                self.assertTrue(text.strip(), relative)
                for marker in markers:
                    self.assertNotIn(marker, text, f"{relative} contains {marker}")

    def test_security_policy_headings(self) -> None:
        text = read_text("SECURITY.md").lower()
        for heading in (
            "область действия",
            "роли",
            "профили",
            "шлюзы",
            "секреты",
            "зависимости",
            "уязвимости",
            "релиз",
        ):
            self.assertIn(heading, text)

    def test_readme_documents_both_directions(self) -> None:
        text = read_text("README.md")
        self.assertIn("Автопереход", text)
        self.assertIn("Автовозврат", text)
        self.assertIn("Windows 10", text)
        self.assertIn("GOST", text.upper())

    def test_no_obvious_secrets_in_shipped_files(self) -> None:
        token = re.compile(r"sk-[A-Za-z0-9]{20,}")
        private_key = "-----BEGIN " + "PRIVATE KEY-----"
        for current, _dirs, files in os.walk(ROOT):
            parts = current.split(os.sep)
            if ".git" in parts or ".gost" in parts or "__pycache__" in parts:
                continue
            for name in files:
                path = os.path.join(current, name)
                if os.path.getsize(path) > 1_000_000:
                    continue
                try:
                    with open(path, "r", encoding="utf-8") as handle:
                        text = handle.read()
                except (OSError, UnicodeDecodeError):
                    continue
                self.assertIsNone(token.search(text), path)
                self.assertNotIn(private_key, text, path)


if __name__ == "__main__":
    unittest.main()
