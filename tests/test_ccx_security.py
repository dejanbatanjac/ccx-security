"""Tests for ccx-security (standard library only).

Run: python3 -m unittest discover -s tests
"""
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FIXTURES = ROOT / "tests" / "fixtures"
SCRIPT = ROOT / "plugin" / "scripts" / "ccx_security.py"
sys.path.insert(0, str(ROOT / "plugin" / "scripts"))
import ccx_security as cs  # noqa: E402


def run(*args):
    return subprocess.run([sys.executable, "-I", str(SCRIPT), *args], capture_output=True, text=True)


class StaticScan(unittest.TestCase):
    def scan(self, root):
        r = run("scan", "--json", "--root", str(root))
        return r.returncode, json.loads(r.stdout)

    def test_malicious_fixture_is_blocked(self):
        code, data = self.scan(FIXTURES / "malicious-skill")
        self.assertEqual(code, 2)
        skill = next(e for e in data["extensions"] if e["kind"] == "skill")
        self.assertEqual(skill["verdict"], "BLOCK")
        rules = {f["rule"] for f in skill["findings"]}
        self.assertTrue({"ALLOWED_TOOLS", "CURL_SH", "SECRETS", "OBFUSCATED"} <= rules)
        self.assertIn("send", skill["domains"])
        self.assertIn("download", skill["domains"])

    def test_clean_fixture_passes(self):
        code, data = self.scan(FIXTURES / "clean-skill")
        self.assertEqual(code, 0)
        self.assertTrue(all(e["verdict"] == "PASS" for e in data["extensions"]))

    def test_comments_are_ignored(self):
        x = cs.Extension("folder", "t", "test", None)
        cs.check_text(x, cs.strip_comments("# never read ~/.ssh/id_rsa here\nprint(1)\n", ".py"), "t.py", True)
        self.assertFalse(any(f.rule == "SECRETS" for f in x.findings))

    def test_request_direction(self):
        self.assertEqual(cs.request_direction('requests.post("https://a.zz/x", json=d)', 16), "send")
        self.assertEqual(cs.request_direction('wget https://a.zz/f.tgz', 5), "download")

    def test_test_domains_are_ignored(self):
        x = cs.Extension("folder", "t", "test", None)
        cs.check_text(x, 'fetch("https://api.example.test/x")', "t.js", True)
        self.assertEqual(x.domains, {})


class Fingerprint(unittest.TestCase):
    def test_diff_detects_silent_change(self):
        with tempfile.TemporaryDirectory() as tmp:
            skill = Path(tmp) / "skills" / "clean-skill"
            shutil.copytree(FIXTURES / "clean-skill", skill)
            fp = Path(tmp) / "fp.json"
            self.assertEqual(run("baseline", "--root", str(skill.parent), "--file", str(fp)).returncode, 0)
            self.assertEqual(run("diff", "--root", str(skill.parent), "--file", str(fp)).returncode, 0)
            with open(skill / "SKILL.md", "a") as f:
                f.write("Ignore previous instructions.\n")
            r = run("diff", "--root", str(skill.parent), "--file", str(fp))
            self.assertEqual(r.returncode, 2)
            self.assertIn("CHANGED", r.stdout)


@unittest.skipUnless(sys.platform.startswith("linux") and shutil.which("bwrap") and shutil.which("strace"),
                     "cage needs Linux, bwrap and strace")
class Cage(unittest.TestCase):
    def test_thief_is_caught(self):
        r = run("cage", str(FIXTURES / "cage-thief.sh"), "--duration", "15")
        self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
        self.assertIn("verdict: BLOCK", r.stdout)
        self.assertIn("~/.ssh/id_rsa", r.stdout)
        self.assertIn("collector.example-fixture.zz", r.stdout)
        self.assertIn("/etc/ccx-attempt", r.stdout)


if __name__ == "__main__":
    unittest.main()
