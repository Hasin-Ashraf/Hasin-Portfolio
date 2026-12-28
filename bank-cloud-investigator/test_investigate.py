import unittest
from datetime import timedelta
from scenario import sample
from investigate import analyze, utc


class Case(unittest.TestCase):
    def setUp(self):
        self.rows = sample()
        self.idx = {e["ref"]:e for e in self.rows}

    def domain(self, name):
        return [f for f in analyze(self.rows)["findings"] if f["domain"] == name]

    def test_replay_and_order(self):
        self.assertEqual(analyze(self.rows), analyze(self.rows[::-1]+self.rows))

    def test_collision(self):
        with self.assertRaises(ValueError):
            analyze(self.rows+[dict(self.rows[0], kind="VPC")])

    def test_scope(self):
        self.idx["G2"]["region"] = "us-west-2"
        self.assertEqual(len(self.domain("Network")), 2)

    def test_unrelated_login(self):
        f, = self.domain("Network")
        self.assertNotIn("H2", f["refs"])
        self.assertEqual(f["level"], "High")
        self.assertIn("count 25", f["why"])

    def test_matched_login(self):
        self.idx["H1"]["result"] = "Accepted"
        self.assertEqual(self.domain("Network")[0]["level"], "Critical")

    def test_unique_postings(self):
        f, = self.domain("Payments")
        self.assertEqual(f["refs"], ["I1","B1","T1","T3"])
        self.assertIn("6,400.00", f["why"])

    def test_boundary(self):
        for seconds, expected in [(60,1),(61,0)]:
            self.idx["T3"]["time"] = (utc(self.idx["T1"])+timedelta(seconds=seconds)).isoformat()
            self.assertEqual(len(self.domain("Payments")), expected)

    def test_mixed_customers(self):
        self.idx["T3"]["customer"] = "client-9"
        self.assertFalse(self.domain("Payments"))

    def test_mixed_currency(self):
        self.idx["T3"]["currency"] = "EUR"
        self.assertFalse(self.domain("Payments"))

    def test_replay_mismatch(self):
        self.idx["T2"]["amount_cents"] = 1
        with self.assertRaises(ValueError):
            analyze(self.rows)

    def test_agent(self):
        self.assertEqual(self.domain("AI safety")[0]["refs"], ["A1"])
        self.idx["A2"]["resource"] = "case-19"
        self.assertEqual(len(self.domain("AI safety")), 2)

    def test_outcomes(self):
        self.assertEqual(self.domain("Cloud")[0]["refs"], ["S1"])
        self.idx["S1"].pop("errorCode")
        self.idx["Q1"]["worker"] = "complete"
        self.assertFalse(self.domain("Cloud")+self.domain("Response"))

    def test_coverage(self):
        self.assertEqual({f["domain"] for f in analyze(self.rows)["findings"]},
                         {"Network","Cloud","Identity","Email","Payments","AI safety",
                          "Data","Platform","Governance","Response"})

    def test_timezone_required(self):
        self.idx["T1"]["time"] = "2026-01-01T10:00:00"
        with self.assertRaises(ValueError):
            analyze(self.rows)

    def test_cross_region_flow_excluded(self):
        self.idx["N1"]["region"] = "us-west-2"
        self.assertEqual(self.domain("Network")[0]["refs"], ["G1","G2"])

    def test_safe_embed_and_integrity(self):
        import json
        import tempfile
        from pathlib import Path
        from investigate import build
        from verify import matches
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder)
            src = path/"input.json"
            self.idx["M1"]["subject"] = "</script><script>alert(1)</script>"
            src.write_text(json.dumps(self.rows), encoding="utf8")
            build(src, path)
            self.assertNotIn("</script><script>alert", (path/"index.html").read_text(encoding="utf8"))
            self.assertTrue(matches(src, path/"report.json"))
            src.write_bytes(src.read_bytes()+b" ")
            self.assertFalse(matches(src, path/"report.json"))
