"""Offline checks only. Never deploy from tests."""
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]


class GuardTests(unittest.TestCase):
    @unittest.skipUnless(os.name == "nt", "Requires Windows PowerShell")
    def test_window_offline(self):
        with tempfile.TemporaryDirectory() as folder:
            subprocess.run(["powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
                            "-File", str(ROOT / "src/app/Build.ps1"), "-OutDir", folder, "-TestWindow"],
                           check=True, timeout=60)

    def test_guard_install_contract(self):
        folder = ROOT
        ps = (folder / "AiTunGuard.ps1").read_text("utf8")
        self.assertEqual(json.loads((folder / "config.json").read_text("utf8"))["enabled_apps"],
                         ["ChatGPT", "Claude", "Gemini", "Antigravity"])
        self.assertIn("$acl.SetAccessRuleProtection($true, $false)", ps)
        self.assertIn("FileAttributes]::ReparsePoint", ps)
        self.assertIn("Assert-ProtectedPath $InstalledConfig $false", ps)
        self.assertIn("GetFolderPath(\"ProgramFiles\")", ps)
        self.assertIn("$ScriptFullPath -ne $InstalledScript", ps)
        self.assertNotIn("-File " + chr(96) + '"$scriptFull', ps)
        self.assertNotIn("chrome.exe", ps.lower())
        self.assertNotIn("msedge.exe", ps.lower())

    @unittest.skipUnless(os.name == "nt", "Requires Windows PowerShell")
    def test_guard_mock_sync(self):
        subprocess.run(["powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
                        "-File", str(ROOT / "tests/test_guard.ps1")], check=True, timeout=45)

    @unittest.skipUnless(os.name == "nt", "Requires Windows PowerShell")
    def test_update_coverage(self):
        subprocess.run(["powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
                        "-File", str(ROOT / "tests/test_updates.ps1")], check=True, timeout=30)
