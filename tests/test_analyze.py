import hashlib
import json
import os
import tempfile
import unittest

from mail_evidence.analyze import analyze_eml, analyze_link, part_text, registrable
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


BAD_CHARSET_PLAIN = (
    b"From: \"PayPal\" <service@example.com>\r\nTo: a@example.org\r\n"
    b"Subject: test\r\nMIME-Version: 1.0\r\n"
    b"Content-Type: text/plain; charset=unknown-8bit\r\n"
    b"Content-Transfer-Encoding: 8bit\r\n\r\n"
    b"Hello, verify your account within 24 hours\r\n"
)

BAD_CHARSET_HTML = (
    b"From: a@example.com\r\nTo: b@example.org\r\nSubject: test\r\nMIME-Version: 1.0\r\n"
    b"Content-Type: text/html; charset=X-Not-A-Real-Charset\r\n"
    b"Content-Transfer-Encoding: 8bit\r\n\r\n"
    b"<p>Click <a href=\"http://192.0.2.10/login\">here</a></p>\r\n"
)


class TestBadEncodings(unittest.TestCase):
    def test_unknown_charset_does_not_crash(self):
        r = analyze_eml(BAD_CHARSET_PLAIN)
        self.assertTrue(any("unsupported charset" in i for i in r["indicators"]))
        self.assertIn("verify your account", r["urgent_words"])

    def test_unknown_charset_html_still_finds_links(self):
        r = analyze_eml(BAD_CHARSET_HTML)
        self.assertEqual(len(r["links"]), 1)
        self.assertEqual(r["links"][0]["url"], "http://192.0.2.10/login")
        self.assertTrue(any("raw IP address" in n for n in r["links"][0]["notes"]))

    def test_part_text_falls_back_to_raw_bytes(self):
        class Part:
            def get_content_charset(self):
                return "unknown-8bit"

            def get_content(self):
                raise LookupError("unknown encoding: unknown-8bit")

            def get_payload(self, decode=False):
                return b"plain bytes"

        text, charset = part_text(Part())
        self.assertEqual(text, "plain bytes")
        self.assertEqual(charset, "unknown-8bit")


BAREDOMAIN_HTML = (
    b"From: a@example.com\r\nTo: b@example.org\r\nSubject: invoice\r\nMIME-Version: 1.0\r\n"
    b"Content-Type: text/html; charset=utf-8\r\n\r\n"
    b"<p>Open <a href=\"https://evil.example/login\">paypal.com/verify</a></p>\r\n"
)


class TestBareDomainLinkText(unittest.TestCase):
    def test_bare_domain_in_link_text_is_compared(self):
        notes = analyze_link("http://evil.example/login", "paypal.com/verify")
        self.assertTrue(any("visible text shows paypal.com" in n for n in notes))

    def test_bare_domain_on_the_same_registrable_domain_is_fine(self):
        notes = analyze_link("https://www.example.com/login", "example.com")
        self.assertFalse(any("visible text shows" in n for n in notes))

    def test_link_text_without_a_domain_is_not_compared(self):
        notes = analyze_link("https://evil.example/login", "Click here")
        self.assertFalse(any("visible text shows" in n for n in notes))

    def test_end_to_end_bare_domain_link(self):
        r = analyze_eml(BAREDOMAIN_HTML)
        self.assertTrue(any("visible text shows paypal.com" in i for i in r["indicators"]))


class TestUrgentWordBoundaries(unittest.TestCase):
    def mail(self, body):
        return (
            "From: a@example.com\r\nTo: b@example.org\r\nSubject: s\r\nMIME-Version: 1.0\r\n"
            "Authentication-Results: mx; spf=pass; dkim=pass; dmarc=pass\r\n"
            "Message-ID: <1@example.com>\r\n"
            "Content-Type: text/plain; charset=utf-8\r\n\r\n" + body + "\r\n"
        ).encode("utf-8")

    def test_words_inside_other_words_are_not_flagged(self):
        r = analyze_eml(self.mail("Our team will react now that the insurgent scene is over."))
        self.assertEqual(r["urgent_words"], [])
        self.assertEqual(r["indicators"], [])

    def test_whole_words_are_still_flagged(self):
        r = analyze_eml(self.mail("This is urgent, please read."))
        self.assertIn("urgent", r["urgent_words"])

    def test_multi_word_phrases_still_match(self):
        r = analyze_eml(self.mail("Reply within 24 hours."))
        self.assertEqual(r["urgent_words"], ["within 24 hours"])

    def test_phrase_with_a_hyphen_still_matches(self):
        r = analyze_eml(self.mail("We saw unusual sign-in activity."))
        self.assertEqual(r["urgent_words"], ["unusual sign-in"])


def html_mail(html):
    return (
        "From: a@example.com\r\nTo: b@example.org\r\nSubject: s\r\nMIME-Version: 1.0\r\n"
        "Authentication-Results: mx; spf=pass; dkim=pass; dmarc=pass\r\n"
        "Message-ID: <1@example.com>\r\n"
        "Content-Type: text/html; charset=utf-8\r\n\r\n" + html + "\r\n"
    ).encode("utf-8")


class TestProtocolRelativeLinks(unittest.TestCase):
    def test_protocol_relative_link_is_checked(self):
        r = analyze_eml(html_mail('<p><a href="//192.0.2.10/login">Open</a></p>'))
        self.assertEqual(len(r["links"]), 1)
        self.assertEqual(r["links"][0]["url"], "http://192.0.2.10/login")
        self.assertTrue(any("raw IP address" in n for n in r["links"][0]["notes"]))

    def test_protocol_relative_link_to_an_ordinary_host_has_no_notes(self):
        r = analyze_eml(html_mail('<p><a href="//example.com/page">Open</a></p>'))
        self.assertEqual(r["links"][0]["url"], "http://example.com/page")
        self.assertEqual(r["links"][0]["notes"], ["link is not HTTPS"])

    def test_other_schemes_are_still_ignored(self):
        r = analyze_eml(html_mail('<p><a href="mailto:a@example.com">Mail</a>'
                                  '<a href="javascript:void(0)">x</a></p>'))
        self.assertEqual(r["links"], [])


class TestNonMailInput(unittest.TestCase):
    def run_cli(self, raw):
        path = os.path.join(tempfile.mkdtemp(), "input.eml")
        with open(path, "wb") as fh:
            fh.write(raw)
        return main([path])

    def test_a_text_file_is_refused(self):
        self.assertEqual(self.run_cli(b"just some notes, no headers here\n"), 2)

    def test_an_empty_file_is_refused(self):
        self.assertEqual(self.run_cli(b""), 2)

    def test_a_real_message_is_still_accepted(self):
        self.assertEqual(self.run_cli(sample("phishing-sample.eml")), 0)


class TestFormAndFrameTargets(unittest.TestCase):
    def test_form_action_is_checked_like_a_link(self):
        r = analyze_eml(html_mail('<form action="http://192.0.2.10/steal" method="post"></form>'))
        self.assertEqual(len(r["links"]), 1)
        self.assertEqual(r["links"][0]["url"], "http://192.0.2.10/steal")
        self.assertTrue(any("raw IP address" in i for i in r["indicators"]))

    def test_frame_source_is_checked(self):
        r = analyze_eml(html_mail('<iframe src="http://xn--pypal-4ve.example/login"></iframe>'))
        self.assertEqual(r["links"][0]["url"], "http://xn--pypal-4ve.example/login")
        self.assertTrue(any("punycode" in i for i in r["indicators"]))

    def test_a_relative_form_action_is_ignored(self):
        r = analyze_eml(html_mail('<form action="/login"><input></form>'))
        self.assertEqual(r["links"], [])

    def test_the_report_labels_a_form_target(self):
        from mail_evidence.report import build_report
        text = build_report(html_mail('<form action="http://192.0.2.10/steal"></form>'))
        self.assertIn("(form action)", text)


def forwarded(inner_headers):
    inner = inner_headers + "Subject: Verify\r\nMIME-Version: 1.0\r\nContent-Type: text/plain\r\n\r\nhi\r\n"
    outer = ("From: colleague@example.org\r\nTo: lab@example.org\r\nSubject: Fwd\r\nMIME-Version: 1.0\r\n"
             "Authentication-Results: mx; spf=pass; dkim=pass; dmarc=pass\r\nMessage-ID: <9@example.org>\r\n"
             "Content-Type: multipart/mixed; boundary=B\r\n\r\n--B\r\nContent-Type: text/plain\r\n\r\nSee below.\r\n"
             "--B\r\nContent-Type: message/rfc822\r\n\r\n" + inner + "\r\n--B--\r\n")
    return outer.encode("utf-8")


class TestForwardedMessages(unittest.TestCase):
    def test_forwarded_message_is_counted(self):
        r = analyze_eml(forwarded("From: a@example.org\r\nTo: v@example.org\r\n"))
        self.assertEqual(r["forwarded"], 1)

    def test_brand_in_a_forwarded_display_name_is_flagged(self):
        r = analyze_eml(forwarded('From: "PayPal" <service@secure-billing.example>\r\nTo: v@example.org\r\n'))
        self.assertTrue(any(i.startswith("forwarded message:") and "paypal" in i for i in r["indicators"]))

    def test_mismatched_reply_to_inside_a_forwarded_message_is_flagged(self):
        r = analyze_eml(forwarded("From: a@example.org\r\nReply-To: b@evil.example\r\nTo: v@example.org\r\n"))
        self.assertTrue(any(i.startswith("forwarded message: Reply-To") for i in r["indicators"]))

    def test_the_report_says_how_many_are_inside(self):
        text = build_report(forwarded("From: a@example.org\r\nTo: v@example.org\r\n"))
        self.assertIn("Forwarded messages inside: 1", text)

    def test_a_plain_mail_says_nothing_about_forwards(self):
        text = build_report(sample("benign-sample.eml"))
        self.assertNotIn("Forwarded messages inside", text)


def attachment_mail(filename, declared):
    return (
        "From: a@example.com\r\nTo: b@example.org\r\nSubject: s\r\nMIME-Version: 1.0\r\n"
        "Authentication-Results: mx; spf=pass; dkim=pass; dmarc=pass\r\nMessage-ID: <1@example.com>\r\n"
        "Content-Type: multipart/mixed; boundary=B\r\n\r\n"
        "--B\r\nContent-Type: text/plain\r\n\r\nsee attached\r\n"
        "--B\r\nContent-Type: " + declared + "; name=" + filename + "\r\n"
        "Content-Disposition: attachment; filename=" + filename + "\r\n"
        "Content-Transfer-Encoding: base64\r\n\r\nTVqQAAMAAAAEAAAA\r\n--B--\r\n"
    ).encode("utf-8")


class TestAttachmentDeclaredType(unittest.TestCase):
    def test_declared_type_is_reported(self):
        r = analyze_eml(attachment_mail("report.pdf", "application/pdf"))
        self.assertEqual(r["attachments"][0]["declared_type"], "application/pdf")

    def test_a_program_declared_as_a_pdf_is_flagged(self):
        r = analyze_eml(attachment_mail("invoice.pdf", "application/x-msdownload"))
        self.assertTrue(any("declared as application/x-msdownload but named .pdf" in i
                            for i in r["indicators"]))

    def test_a_matching_type_is_not_flagged(self):
        r = analyze_eml(attachment_mail("report.pdf", "application/pdf"))
        self.assertFalse(any("declared as" in i for i in r["indicators"]))

    def test_the_report_shows_the_type(self):
        text = build_report(attachment_mail("invoice.pdf", "application/x-msdownload"))
        self.assertIn("invoice.pdf (application/x-msdownload)", text)


class TestMetaRefresh(unittest.TestCase):
    def test_a_meta_refresh_target_is_checked(self):
        r = analyze_eml(html_mail('<meta http-equiv="refresh" content="0;url=http://192.0.2.10/login">'))
        self.assertEqual(len(r["links"]), 1)
        self.assertEqual(r["links"][0]["url"], "http://192.0.2.10/login")
        self.assertTrue(any("raw IP address" in i for i in r["indicators"]))

    def test_quoted_url_in_the_content_is_handled(self):
        r = analyze_eml(html_mail("<meta http-equiv=\"refresh\" content=\"0; URL='https://example.com/x'\">"))
        self.assertEqual(r["links"][0]["url"], "https://example.com/x")

    def test_a_refresh_without_a_url_is_ignored(self):
        r = analyze_eml(html_mail('<meta http-equiv="refresh" content="30">'))
        self.assertEqual(r["links"], [])

    def test_the_report_labels_a_meta_refresh(self):
        from mail_evidence.report import build_report
        text = build_report(html_mail('<meta http-equiv="refresh" content="0;url=http://192.0.2.10/x">'))
        self.assertIn("(meta refresh)", text)


def received_mail(newest, oldest):
    return (
        "From: a@example.com\r\nTo: b@example.org\r\nSubject: s\r\nMIME-Version: 1.0\r\n"
        "Authentication-Results: mx; spf=pass; dkim=pass; dmarc=pass\r\nMessage-ID: <1@example.com>\r\n"
        "Received: from mx2 by mx1; " + newest + "\r\n"
        "Received: from src by mx2; " + oldest + "\r\n"
        "Content-Type: text/plain\r\n\r\nhello\r\n"
    ).encode("utf-8")


class TestReceivedDelay(unittest.TestCase):
    def test_a_fast_delivery_is_not_flagged(self):
        r = analyze_eml(received_mail("Fri, 18 Dec 2026 10:00:00 +0000", "Fri, 18 Dec 2026 09:00:00 +0000"))
        self.assertEqual(r["received_span_hours"], 1.0)
        self.assertFalse(any("hop" in i for i in r["indicators"]))

    def test_a_long_delay_is_flagged(self):
        r = analyze_eml(received_mail("Fri, 18 Dec 2026 10:00:00 +0000", "Thu, 17 Dec 2026 20:00:00 +0000"))
        self.assertEqual(r["received_span_hours"], 14.0)
        self.assertTrue(any("14.0 hours between the first and last server hop" in i
                            for i in r["indicators"]))

    def test_one_hop_has_no_span(self):
        raw = ("From: a@example.com\r\nReceived: from a by b; Fri, 18 Dec 2026 10:00:00 +0000\r\n"
               "\r\nbody\r\n").encode()
        r = analyze_eml(raw)
        self.assertIsNone(r["received_span_hours"])

    def test_unparsable_dates_are_skipped(self):
        r = analyze_eml(received_mail("Fri, 18 Dec 2026 10:00:00 +0000", "not a date"))
        self.assertIsNone(r["received_span_hours"])

    def test_the_report_shows_the_span(self):
        text = build_report(received_mail("Fri, 18 Dec 2026 10:00:00 +0000",
                                          "Thu, 17 Dec 2026 20:00:00 +0000"))
        self.assertIn("14.0 h from first to last", text)


class TestDataUriLinks(unittest.TestCase):
    def test_a_data_uri_link_is_reported(self):
        r = analyze_eml(html_mail('<a href="data:text/html;base64,PHNjcmlwdD4=">Open</a>'))
        self.assertEqual(len(r["links"]), 1)
        self.assertTrue(any("data: URI" in i for i in r["indicators"]))

    def test_a_long_data_uri_is_shortened_in_the_report(self):
        from mail_evidence.report import build_report
        text = build_report(html_mail('<a href="data:text/plain;base64,' + "A" * 200 + '">x</a>'))
        self.assertIn("...", text)
        self.assertNotIn("A" * 200, text)

    def test_ordinary_links_are_unaffected(self):
        r = analyze_eml(html_mail('<a href="https://example.com/x">example.com</a>'))
        self.assertEqual(r["links"][0]["url"], "https://example.com/x")
        self.assertFalse(any("data:" in i for i in r["indicators"]))


class TestJsonOutput(unittest.TestCase):
    def run_json(self, path):
        import contextlib
        import io
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = main([path, "--json"])
        return code, json.loads(out.getvalue())

    def test_json_output_has_the_findings(self):
        code, data = self.run_json(os.path.join(SAMPLES, "phishing-sample.eml"))
        self.assertEqual(code, 0)
        self.assertEqual(data["summary"], "13 indicators found")
        self.assertEqual(len(data["indicators"]), 13)
        self.assertEqual(data["file"], "phishing-sample.eml")
        self.assertEqual(len(data["file_sha256"]), 64)

    def test_json_output_of_a_benign_mail(self):
        code, data = self.run_json(os.path.join(SAMPLES, "benign-sample.eml"))
        self.assertEqual(code, 0)
        self.assertEqual(data["indicators"], [])

    def test_json_still_refuses_a_non_mail_file(self):
        path = os.path.join(tempfile.mkdtemp(), "notes.txt")
        with open(path, "w") as fh:
            fh.write("no headers here")
        self.assertEqual(main([path, "--json"]), 2)


class TestFailOnIndicators(unittest.TestCase):
    def test_phishing_sample_exits_one(self):
        self.assertEqual(main([os.path.join(SAMPLES, "phishing-sample.eml"), "--fail-on-indicators"]), 1)

    def test_benign_sample_exits_zero(self):
        self.assertEqual(main([os.path.join(SAMPLES, "benign-sample.eml"), "--fail-on-indicators"]), 0)

    def test_without_the_flag_phishing_still_exits_zero(self):
        self.assertEqual(main([os.path.join(SAMPLES, "phishing-sample.eml")]), 0)

    def test_the_flag_works_with_json(self):
        self.assertEqual(main([os.path.join(SAMPLES, "phishing-sample.eml"), "--json",
                               "--fail-on-indicators"]), 1)

    def test_a_file_that_is_not_a_mail_still_exits_two(self):
        path = os.path.join(tempfile.mkdtemp(), "notes.txt")
        with open(path, "w") as fh:
            fh.write("no headers")
        self.assertEqual(main([path, "--fail-on-indicators"]), 2)


class TestToolVersion(unittest.TestCase):
    def test_the_report_says_which_version_produced_it(self):
        from mail_evidence import __version__
        text = build_report(sample("benign-sample.eml"), "benign-sample.eml")
        self.assertIn("- Produced by: mail-evidence %s" % __version__, text)

    def test_the_json_carries_the_version(self):
        import contextlib
        import io
        from mail_evidence import __version__
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            main([os.path.join(SAMPLES, "benign-sample.eml"), "--json"])
        self.assertEqual(json.loads(out.getvalue())["tool"], "mail-evidence %s" % __version__)


class TestBaseHref(unittest.TestCase):
    def test_a_base_href_is_checked(self):
        r = analyze_eml(html_mail('<base href="http://192.0.2.10/"><a href="login">Sign in</a>'))
        self.assertTrue(any(l["text"] == "[base href]" for l in r["links"]))
        self.assertTrue(any("raw IP address" in i for i in r["indicators"]))

    def test_an_ordinary_base_href_is_listed_without_notes(self):
        r = analyze_eml(html_mail('<base href="https://example.com/"><a href="/x">x</a>'))
        base = [l for l in r["links"] if l["text"] == "[base href]"][0]
        self.assertEqual(base["notes"], [])

    def test_the_report_labels_the_base_href(self):
        from mail_evidence.report import build_report
        text = build_report(html_mail('<base href="http://192.0.2.10/">'))
        self.assertIn("(base href)", text)

    def test_no_base_tag_changes_nothing(self):
        r = analyze_eml(html_mail('<a href="https://example.com/x">x</a>'))
        self.assertEqual([l["text"] for l in r["links"]], ["x"])


class TestBidiFilename(unittest.TestCase):
    def test_a_right_to_left_override_in_the_name_is_flagged(self):
        r = analyze_eml(attachment_mail("invoice\u202efdp.exe", "application/octet-stream"))
        a = r["attachments"][0]
        self.assertTrue(any("text-direction character" in n for n in a["notes"]))
        self.assertTrue(any("U+202E" in n for n in a["notes"]))
        self.assertTrue(any("text-direction character" in i for i in r["indicators"]))

    def test_an_ordinary_name_is_not_flagged(self):
        r = analyze_eml(attachment_mail("report.pdf", "application/pdf"))
        self.assertFalse(any("text-direction" in n for n in r["attachments"][0]["notes"]))

    def test_the_indicator_names_the_codepoint(self):
        r = analyze_eml(attachment_mail("a\u202eb.exe", "application/octet-stream"))
        self.assertTrue(any("U+202E" in i for i in r["indicators"]))


class TestEveryClickableLink(unittest.TestCase):
    def test_an_image_map_area_is_collected(self):
        r = analyze_eml(html_mail('<img src="x.png" usemap="#m"><map name="m">'
                                  '<area href="http://192.0.2.10/go" alt="go"></map>'))
        self.assertEqual(len(r["links"]), 1)
        self.assertEqual(r["links"][0]["url"], "http://192.0.2.10/go")
        self.assertEqual(r["links"][0]["text"], "[area href]")
        self.assertTrue(any("raw IP address" in n for n in r["links"][0]["notes"]))

    def test_an_area_without_a_target_is_ignored(self):
        r = analyze_eml(html_mail('<map name="m"><area alt="go"></map>'))
        self.assertEqual(r["links"], [])

    def test_a_link_with_no_closing_tag_does_not_swallow_the_next(self):
        r = analyze_eml(html_mail('<a href="http://192.0.2.10/one">one '
                                  '<a href="https://example.com/two">two</a>'))
        self.assertEqual([l["url"] for l in r["links"]],
                         ["http://192.0.2.10/one", "https://example.com/two"])
        self.assertEqual([l["text"] for l in r["links"]], ["one", "two"])

    def test_the_report_labels_the_area_link(self):
        text = build_report(html_mail('<map name="m"><area href="http://192.0.2.10/go"></map>'))
        self.assertIn("(area href)", text)


class TestFromWithoutDomain(unittest.TestCase):
    def mail(self, from_header):
        return ("From: " + from_header + "\r\nTo: b@example.org\r\nSubject: s\r\n"
                "Message-ID: <1@example.com>\r\n"
                "Authentication-Results: mx; spf=pass; dkim=pass; dmarc=pass\r\n"
                "Content-Type: text/plain; charset=utf-8\r\n\r\nhi\r\n").encode("utf-8")

    def test_a_bare_name_in_from_is_flagged(self):
        r = analyze_eml(self.mail("bob"))
        self.assertTrue(any("has no domain" in i for i in r["indicators"]))
        self.assertTrue(any("(bob)" in i for i in r["indicators"]))

    def test_a_bare_name_behind_a_display_name_is_flagged(self):
        r = analyze_eml(self.mail("Akshay <bob>"))
        self.assertTrue(any("From address (bob) has no domain" in i for i in r["indicators"]))

    def test_an_ordinary_address_is_not_flagged(self):
        r = analyze_eml(self.mail("a@example.com"))
        self.assertFalse(any("has no domain" in i for i in r["indicators"]))

    def test_an_empty_from_for_a_bounce_is_not_flagged(self):
        r = analyze_eml(self.mail("<>"))
        self.assertFalse(any("has no domain" in i for i in r["indicators"]))


class TestScriptInBody(unittest.TestCase):
    def test_an_inline_script_is_flagged(self):
        r = analyze_eml(html_mail('<script>alert(1)</script>'))
        self.assertTrue(any("carries 1 script tag" in i for i in r["indicators"]))

    def test_a_remote_script_is_listed_and_checked(self):
        r = analyze_eml(html_mail('<script src="http://192.0.2.10/x.js"></script>'))
        self.assertEqual([l["url"] for l in r["links"]], ["http://192.0.2.10/x.js"])
        self.assertEqual(r["links"][0]["text"], "[script src]")
        self.assertTrue(any("raw IP address" in i for i in r["indicators"]))

    def test_a_body_with_no_script_is_not_flagged(self):
        r = analyze_eml(html_mail('<p><a href="https://example.com/x">x</a></p>'))
        self.assertFalse(any("script" in i for i in r["indicators"]))

    def test_the_report_labels_the_script_source(self):
        text = build_report(html_mail('<script src="http://192.0.2.10/x.js"></script>'))
        self.assertIn("(script src)", text)


class TestNonAsciiHost(unittest.TestCase):
    def test_a_cyrillic_lookalike_host_is_flagged(self):
        notes = analyze_link("https://p\u0430ypal.com/verify", "")
        self.assertTrue(any("non-ASCII" in n for n in notes))
        self.assertTrue(any("mixes scripts" in n for n in notes))

    def test_an_ordinary_idn_host_is_flagged_without_claiming_mixing(self):
        notes = analyze_link("https://\u4f8b\u3048.jp/x", "")
        self.assertTrue(any("non-ASCII" in n for n in notes))
        self.assertFalse(any("mixes scripts" in n for n in notes))

    def test_a_plain_ascii_host_is_not_flagged(self):
        self.assertEqual(analyze_link("https://example.com/x", ""), [])

    def test_the_report_carries_the_indicator(self):
        r = analyze_eml(html_mail('<a href="https://p\u0430ypal.com/verify">paypal.com</a>'))
        self.assertTrue(any("non-ASCII" in i for i in r["indicators"]))


class TestRemoteImages(unittest.TestCase):
    def test_a_remote_image_is_listed_and_flagged(self):
        r = analyze_eml(html_mail('<img src="http://192.0.2.10/p.gif" width="1" height="1">'))
        self.assertEqual([i["url"] for i in r["images"]], ["http://192.0.2.10/p.gif"])
        self.assertTrue(any("loads 1 remote image" in i for i in r["indicators"]))
        self.assertTrue(any("raw IP address" in i for i in r["indicators"]))

    def test_a_protocol_relative_image_is_read_as_http(self):
        r = analyze_eml(html_mail('<img src="//tracker.example/p.gif">'))
        self.assertEqual(r["images"][0]["url"], "http://tracker.example/p.gif")

    def test_a_cid_image_is_not_counted_as_remote(self):
        r = analyze_eml(html_mail('<img src="cid:logo"><img src="http://example.com/logo.png">'))
        self.assertEqual([i["url"] for i in r["images"]], ["http://example.com/logo.png"])

    def test_a_body_with_no_images_has_none(self):
        r = analyze_eml(html_mail('<p>plain</p>'))
        self.assertEqual(r["images"], [])
        self.assertFalse(any("remote image" in i for i in r["indicators"]))

    def test_the_report_lists_them(self):
        text = build_report(html_mail('<img src="http://192.0.2.10/p.gif">'))
        self.assertIn("## Remote images (1)", text)
        self.assertIn("- http://192.0.2.10/p.gif", text)


class TestRiskyLinkTarget(unittest.TestCase):
    def test_a_link_to_a_program_is_flagged(self):
        self.assertTrue(any("risky extension" in n
                            for n in analyze_link("https://example.com/setup.exe", "")))

    def test_a_link_with_a_double_extension_is_flagged_as_such(self):
        notes = analyze_link("https://example.com/invoice.pdf.exe", "")
        self.assertTrue(any("double extension" in n for n in notes))
        self.assertFalse(any("risky extension" in n for n in notes))

    def test_an_ordinary_document_link_is_not_flagged(self):
        self.assertEqual(analyze_link("https://example.com/report.pdf", ""), [])

    def test_a_link_to_a_folder_is_not_flagged(self):
        self.assertEqual(analyze_link("https://example.com/downloads/", ""), [])


class TestAttachmentNameIsAPath(unittest.TestCase):
    def mail(self, filename):
        return ("From: a@example.com\r\nTo: b@example.org\r\nSubject: s\r\n"
                "Message-ID: <1@example.com>\r\n"
                "Authentication-Results: mx; spf=pass; dkim=pass; dmarc=pass\r\n"
                "Content-Type: multipart/mixed; boundary=B\r\n\r\n"
                "--B\r\nContent-Type: text/plain\r\n\r\nhi\r\n"
                "--B\r\nContent-Type: application/pdf\r\n"
                "Content-Disposition: attachment; filename=\"" + filename + "\"\r\n"
                "Content-Transfer-Encoding: base64\r\n\r\nTVqQ\r\n--B--\r\n").encode("utf-8")

    def test_a_windows_path_is_noted(self):
        bs = chr(92)
        path = "C:" + bs + "Users" + bs + "bob" + bs + "invoice.pdf"
        r = analyze_eml(self.mail(path))
        self.assertTrue(any("drive letter" in n for n in r["attachments"][0]["notes"]))

    def test_a_posix_path_is_noted_with_the_file_name(self):
        r = analyze_eml(self.mail("/home/bob/invoice.pdf"))
        self.assertTrue(any("full path" in n and "invoice.pdf" in n
                            for n in r["attachments"][0]["notes"]))

    def test_a_plain_name_is_not_noted(self):
        r = analyze_eml(self.mail("invoice.pdf"))
        self.assertEqual(r["attachments"][0]["notes"], [])


if __name__ == "__main__":
    unittest.main()
