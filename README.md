# mail-evidence-checker

Give it a saved `.eml` file. It writes a one-page Markdown report: headers, SPF/DKIM/DMARC results as written in the headers, the Received chain, every link, every attachment with its SHA-256, and a list of indicators. Python 3.10+, standard library only, fully offline.

> Built with AI assistance as a learning and portfolio project, extending ideas from my earlier PhishShield project. It is a triage aid, not a security product, and has not been independently audited.

## Usage

```
python -m mail_evidence samples/phishing-sample.eml
python -m mail_evidence suspicious.eml --out report.md
python -m mail_evidence suspicious.eml --json
```

Save a mail as `.eml` from your mail client first (in Gmail: open the mail, "Download message"). The tool never opens links and never runs or opens attachments. It only hashes them.

`--fail-on-indicators` exits 1 when the mail has any indicator, so a script can branch on it without reading the report. Exit 0 means no indicators, 2 means the file was not usable; without the flag the exit code is always 0.

Every report and JSON output names the tool version that produced it, so a saved report can be tied to the code that made it.

`--json` prints the same findings as JSON instead of the Markdown report - headers, auth results, Received chain, links, attachments, indicators, the file's own SHA-256 - so it can be used from a script. The JSON is not a stable API: field names may change between versions.

A file with no mail headers at all - a text note, a PDF, an empty file - is refused with a message saying so, rather than reported as a mail with missing headers.

## What it checks

- Reply-To or Return-Path domain different from the From domain. A From header carrying a bare name instead of an address ("From: bob") is flagged too, because every one of those comparisons is skipped when there is no domain to compare, and a mail client shows a sender it cannot reply to.
- How long the message sat between its first and last server hop, from the `Received` timestamps, and a flag when that is six hours or more. A long gap is not proof of anything, but a phish queued for hours before delivery is common.
- The same header checks inside a forwarded message: a mail forwarded as an attachment (`message/rfc822`) carries its own From, Reply-To and Return-Path, and those are where the impersonation sits. Those indicators are prefixed "forwarded message:" and the report says how many forwards it looked into.
- Display name naming a well-known brand (PayPal, Microsoft, Google, Amazon, Apple, bank, Netflix) while the sender domain is different.
- SPF, DKIM, DMARC values in the `Authentication-Results` header that are not pass/none, and a missing header.
- Links (from text and HTML parts): raw IP address, URL shortener, punycode host, a host written in non-ASCII characters (a Cyrillic `p\u0430ypal.com` reads as `paypal.com`), with "mixes scripts" when Latin letters sit beside another script, `user@host` trick, plain HTTP, and visible link text showing a different domain than the real target. The visible text is compared whether it is a full URL or a bare domain written without `http://` ("paypal.com/verify"), which is how phishing mails usually show it. Links written protocol-relative (`//host/path`) are checked as `http`, since a mail has no page for them to inherit a scheme from. A link that carries its own page (`data:` URI) has nothing to resolve, so it is reported as an indicator instead of being skipped. A `<base href>` is listed too, because it changes where every relative link in the mail actually points. A link whose path ends in a program (`.exe`, `.js`, `.scr` and the rest of the risky list) or in a double extension like `invoice.pdf.exe` is flagged too, since a mail that asks you to click a download is the same lure as an attachment. A `<script>` in the body is an indicator on its own, since a mail never needs one, and a script `src` is listed and checked like a link. Form `action` targets, frame `src` targets, image-map `<area href>` regions and `<meta http-equiv="refresh">` redirects are checked the same way, because they are where a credential-harvesting page actually sends the data and they are invisible in the rendered mail.
- Remote images: every `<img src>` that points at the web is listed, because it is fetched the moment the mail is opened, which is how a tracking pixel learns the mail was read. An image host that is a raw IP address is an indicator of its own. A `cid:` image carried in the message itself is not counted.
- An attachment name that is really a path is noted: a Unix path is reported with the file name it hides, and a Windows path, whose separators the header parser eats, is recognised by its drive letter. The path says something about the sender's machine that the report should not pass on as if it were the file name.
- Attachments: SHA-256, size and the type the mail declares for the file, which can contradict the name. A file called `invoice.pdf` declared `application/x-msdownload` is flagged, because the name is what the reader sees and the type is what the mail client was told. Risky file types (for example .exe, .js, .iso, macro Office files, archives), double extensions like `invoice.pdf.exe`, and names carrying a text-direction character, which makes a file display one extension while storing another (`invoice` + U+202E + `fdp.exe` is shown as `invoiceexe.pdf`).
- Pressure wording from a short fixed list ("urgent", "within 24 hours", "verify your account", and similar), matched as whole words so "insurgent" or "react now" do not count.
- A body part that declares a charset Python does not know (real spam often says `unknown-8bit` or an `X-` name). The text is read as raw bytes, the run continues, and the report says so as an indicator.

## Samples

`samples/` has two made-up mails (`example` domains and documentation IP addresses, nothing real) and the reports generated from them. The phishing sample gives 13 indicators, the benign sample gives none. A test checks that the committed reports match what the tool produces now.

## Tested

`python -m unittest discover -s tests` runs 100 tests on both samples: each indicator type, the attachment hash against an independently computed SHA-256, missing headers, empty input, the CLI exit codes, the committed reports, mail that declares an unusable charset (which used to stop the run with a traceback), bare-domain link text compared against the real target, pressure words matched only as whole words, protocol-relative links checked instead of skipped, a file with no mail headers refused instead of reported, form and frame targets checked like links, the header checks repeated inside a forwarded message, an attachment declared as a program while named as a document, meta-refresh redirects, the first-to-last hop span, data: URI links, the JSON output, the exit code with --fail-on-indicators, the version line in both outputs, base href handling, an attachment name hiding its extension behind a text-direction override, image-map area links, a link with no closing tag not swallowing the next one, a From header with no domain, a script in the HTML body, a non-ASCII host in a link, remote images including a tracking pixel, a link pointing at a program or a double extension, and an attachment name that is a full path. CI is set up for Linux, macOS and Windows with Python 3.10 and 3.12 (see the Actions tab for the current result).

## Limits (honest list)

- Indicators are reasons to look closer, not proof. A mail with none can still be malicious, and a legitimate mail can trigger some.
- The hop timestamps are whatever the servers wrote, and a forged or missing `Received` line can hide the real path. The span is a hint, not a measurement.
- The authentication results are only what a mail server wrote in the headers. The tool does not run SPF, DKIM or DMARC checks itself and cannot tell whether the headers were forged.
- Domain comparison uses the last two labels (so `example.co.uk` is treated as `co.uk`), not the public suffix list.
- No link reputation lookups, no sandboxing, no attachment content analysis, no look-alike-domain detection beyond the brand-in-display-name check and punycode.
- Brand and wording lists are short and English only.
- When a part declares a charset the standard library does not know, the text is decoded as UTF-8 with replacement characters, so characters can show as `?`. The indicator says which charset was declared; it does not tell you what the sender meant.

## License

MIT
