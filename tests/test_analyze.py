import hashlib
import os
import tempfile
import unittest

from mail_evidence.analyze import analyze_eml, analyze_link, registrable
from mail_evidence.cli import main
from mail_evidence.report import build_report

HERE = os.path.dirname(__file__)
SAMPLES = os.path.join(HERE, "..", "samples")


def sample(name):
    with open(os.path.join(SAMPLES, name), "rb") as f:
        return f.read()


class TestAnalyze(unittest.TestCase):
    def setUp(self):
        self.p = analyze_eml(sample("phishing-sample.eml"))
        self.b = analyze_eml(sample("benign-sample.eml"))

    def has(self, r, text):
        return any(text in i for i in r["indicators"])

    def test_benign_has_no_indicators(self):
        self.assertEqual(self.b["indicators"], [])
        self.assertEqual(self.b["summary"], "no indicators found")
        self.assertEqual(self.b["auth"], {"spf": "pass", "dkim": "pass", "dmarc": "pass"})
        self.assertEqual(len(self.b["links"]), 1)

    def test_reply_to_and_return_path_mismatch(self):
        self.assertTrue(self.has(self.p, "Reply-To domain"))
        self.assertTrue(self.has(self.p, "Return-Path domain"))

    def test_display_name_brand(self):
        self.assertTrue(self.has(self.p, "display name mentions 'paypal'"))

    def test_auth_failures(self):
        self.assertEqual(self.p["auth"]["spf"], "fail")
        self.assertTrue(self.has(self.p, "SPF result"))
        self.assertTrue(self.has(self.p, "DMARC result"))

    def test_links(self):
        urls = {l["url"] for l in self.p["links"]}
        self.assertEqual(urls, {"http://203.0.113.9/login", "http://bit.ly/3fake"})
        self.assertTrue(self.has(self.p, "raw IP"))
        self.assertTrue(self.has(self.p, "shortener"))
        self.assertTrue(self.has(self.p, "visible text shows www.paypal.com"))

    def test_attachment_hash_and_flags(self):
        a = self.p["attachments"][0]
        self.assertEqual(a["filename"], "invoice.pdf.exe")
        self.assertEqual(a["sha256"], hashlib.sha256(b"MZ\x90\x00\x03\x00\x00\x00\x04\x00\x00\x00").hexdigest())
        self.assertIn("double extension", a["notes"])

    def test_urgent_words(self):
        self.assertIn("urgent", self.p["urgent_words"])

    def test_missing_auth_header_flagged(self):
        r = analyze_eml(b"From: a@x.example\nSubject: hi\n\nbody\n")
        self.assertTrue(self.has(r, "no Authentication-Results"))
        self.assertTrue(self.has(r, "no Message-ID"))

    def test_link_helpers(self):
        self.assertEqual(registrable("a.b.example.com"), "example.com")
        self.assertIn("punycode", " ".join(analyze_link("https://xn--pypal-4ve.example/", "")))
        self.assertIn("user@host", " ".join(analyze_link("https://paypal.com@evil.example/", "")))
        self.assertEqual(analyze_link("https://ok.example/", "https://ok.example/"), [])

    def test_empty_input_does_not_crash(self):
        self.assertEqual(analyze_eml(b"")["links"], [])


class TestReportCli(unittest.TestCase):
    def test_report_has_file_hash_and_sections(self):
        raw = sample("phishing-sample.eml")
        t = build_report(raw, "phishing-sample.eml")
        self.assertIn(hashlib.sha256(raw).hexdigest(), t)
        for s in ("## Headers", "## Links (2)", "## Attachments (1)", "## Indicators", "No link was opened"):
            self.assertIn(s, t)

    def test_committed_sample_reports_are_current(self):
        for n in ("phishing-sample", "benign-sample"):
            with open(os.path.join(SAMPLES, n + "-report.md"), encoding="utf-8") as f:
                self.assertEqual(f.read(), build_report(sample(n + ".eml"), n + ".eml"))

    def test_cli(self):
        out = os.path.join(tempfile.mkdtemp(), "r.md")
        self.assertEqual(main([os.path.join(SAMPLES, "benign-sample.eml"), "--out", out]), 0)
        self.assertTrue(os.path.getsize(out) > 0)
        self.assertEqual(main(["/no/such/file.eml"]), 2)


if __name__ == "__main__":
    unittest.main()
