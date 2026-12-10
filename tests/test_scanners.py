import unittest
from pathlib import Path
from vulnscan.scanners import scan_secrets, scan_code, parse_requirements, query_osv

APP = Path(__file__).parent / "fixtures" / "vuln_app"


class TestScanners(unittest.TestCase):
    def test_secrets_found_and_masked(self):
        f = scan_secrets(APP)
        rules = {x.rule for x in f}
        self.assertIn("aws-access-key", rules)
        self.assertIn("hardcoded-password", rules)
        for x in f:
            self.assertNotIn("AKIAIOSFODNN7EXAMPLE", x.message)
            self.assertNotIn("SuperSecret123", x.message)

    def test_insecure_code(self):
        rules = [x.rule for x in scan_code(APP)]
        for r in ["eval-exec", "subprocess-shell", "os-command", "unsafe-deserialization",
                  "weak-hash", "tls-verify-off", "sql-injection"]:
            self.assertIn(r, rules)
        self.assertEqual(rules.count("yaml-load"), 1, "SafeLoader call must not be flagged")
        self.assertEqual(rules.count("sql-injection"), 1, "parameterised query must not be flagged")
        self.assertTrue(all(x.cwe for x in scan_code(APP)))

    def test_requirements_only_pinned(self):
        pins = parse_requirements(APP)
        self.assertEqual([(p, v) for _, _, p, v in pins], [("requests", "2.19.0")])

    def test_osv_offline(self):
        fake = lambda body: {"results": [{"vulns": [{"id": "GHSA-test"}]}]}
        f = query_osv(parse_requirements(APP), fetch=fake)
        self.assertEqual(f[0].rule, "GHSA-test")
        self.assertIn("requests==2.19.0", f[0].message)


class TestCli(unittest.TestCase):
    def test_reports_and_exit_code(self):
        import json, tempfile
        from vulnscan.__main__ import main
        with tempfile.TemporaryDirectory() as d:
            j, h = Path(d) / "r.json", Path(d) / "r.html"
            code = main([str(APP), "--offline", "--json", str(j), "--html", str(h)])
            self.assertEqual(code, 1)  # HIGH findings present -> CI should fail
            self.assertTrue(json.loads(j.read_text())[0]["severity"] in ("CRITICAL", "HIGH"))
            report = h.read_text()
            self.assertIn("vulnscan report", report)
            major = report.split("Major findings", 1)[1].split("All findings", 1)[0]
            self.assertIn("aws-access-key", major)  # CRITICAL highlighted
            self.assertNotIn("weak-hash", major)  # MEDIUM only in the full table

    def test_clean_dir_passes(self):
        import tempfile
        from vulnscan.__main__ import main
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "ok.py").write_text("print('hello')\n")
            self.assertEqual(main([d, "--offline"]), 0)


if __name__ == "__main__":
    unittest.main()
