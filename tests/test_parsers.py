import os, sys, unittest
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from email_auth_check import parse_spf, parse_dmarc, parse_dkim, parse_mx, check


class T(unittest.TestCase):
    def test_spf_ok(self):
        r = parse_spf(["google-site-verification=x", "v=spf1 include:_spf.google.com ~all"])
        self.assertTrue(r["found"]); self.assertEqual(r["lookups"], 1); self.assertEqual(r["issues"], [])

    def test_spf_missing_and_plus_all(self):
        self.assertFalse(parse_spf(["hello"])["found"])
        self.assertTrue(any("+all" in i for i in parse_spf(["v=spf1 +all"])["issues"]))

    def test_spf_too_many_lookups_and_duplicates(self):
        rec = "v=spf1 " + " ".join("include:s%d.example.com" % i for i in range(11)) + " -all"
        self.assertTrue(any("at most 10" in i for i in parse_spf([rec])["issues"]))
        self.assertTrue(any("more than one" in i for i in parse_spf(["v=spf1 -all", "v=spf1 ~all"])["issues"]))

    def test_dmarc(self):
        r = parse_dmarc(["v=DMARC1; p=reject; rua=mailto:d@example.com; pct=100"])
        self.assertEqual(r["policy"], "reject"); self.assertEqual(r["issues"], [])
        r = parse_dmarc(["v=DMARC1; p=none"])
        self.assertEqual(len(r["issues"]), 2)
        self.assertFalse(parse_dmarc([])["found"])

    def test_dkim(self):
        self.assertTrue(parse_dkim(["v=DKIM1; k=rsa; p=" + "A" * 220])["found"])
        self.assertTrue(any("revoked" in i for i in parse_dkim(["v=DKIM1; p="])["issues"]))
        self.assertFalse(parse_dkim([])["found"])

    def test_mx_sorted(self):
        r = parse_mx(["20 b.example.com.", "10 a.example.com."])
        self.assertEqual(r["hosts"][0], (10, "a.example.com"))

    def test_check_with_fake_resolver(self):
        db = {("ex.com", "TXT"): ["v=spf1 -all"], ("_dmarc.ex.com", "TXT"): ["v=DMARC1; p=quarantine; rua=mailto:a@ex.com"],
              ("ex.com", "MX"): ["10 mx.ex.com."], ("s1._domainkey.ex.com", "TXT"): ["v=DKIM1; p=" + "B" * 220]}
        r = check("EX.com.", ["s1"], resolver=lambda n, t: db.get((n, t), []))
        self.assertTrue(r["spf"]["found"] and r["dmarc"]["found"] and r["mx"]["found"] and r["dkim"]["s1"]["found"])


if __name__ == "__main__":
    unittest.main()
