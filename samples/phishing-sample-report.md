# Mail evidence report

- File: `phishing-sample.eml`
- Produced by: mail-evidence 0.1.0
- File SHA-256: `abcafe66caf931dfd81814fb0450b2f35995ced4f5d6f8284044aa14da782963`
- Result: **13 indicators found**

## Headers

- From: PayPal Support <support@paypa1-secure.example>
- To: victim@example.test
- Reply-To: helpdesk@mail-collect.example
- Return-Path: <bounce@random-sender.example>
- Subject: URGENT: verify your account within 24 hours
- Date: Sat, 05 Dec 2026 10:00:00 +0000
- Message-ID: <abc123@paypa1-secure.example>
- SPF / DKIM / DMARC (as written in the headers): spf=fail, dkim=none, dmarc=fail

## Received chain (1 hops, newest first)

1. from unknown (203.0.113.7) by mx.example.test; Sat, 05 Dec 2026 10:00:05 +0000

## Links (2)

- http://203.0.113.9/login (shown as "https://www.paypal.com/secure")  <- link goes to a raw IP address; link is not HTTPS; visible text shows www.paypal.com but link goes to 203.0.113.9
- http://bit.ly/3fake (shown as "Click here")  <- link uses a URL shortener; link is not HTTPS

## Remote images (0)

(none)

## Attachments (1)

- invoice.pdf.exe (application/octet-stream), 12 bytes, SHA-256 `d930a77b4e5a6df96f8be687f754be90fa6da7939406d214814a80393847ce1b`  <- risky file type (.exe); double extension

## Indicators

- Reply-To domain (mail-collect.example) differs from From domain (paypa1-secure.example)
- Return-Path domain (random-sender.example) differs from From domain (paypa1-secure.example)
- display name mentions 'paypal' but sender domain is paypa1-secure.example
- SPF result in headers is 'fail'
- DMARC result in headers is 'fail'
- attachment invoice.pdf.exe: risky file type (.exe)
- attachment invoice.pdf.exe: double extension
- link http://203.0.113.9/login: link goes to a raw IP address
- link http://203.0.113.9/login: link is not HTTPS
- link http://203.0.113.9/login: visible text shows www.paypal.com but link goes to 203.0.113.9
- link http://bit.ly/3fake: link uses a URL shortener
- link http://bit.ly/3fake: link is not HTTPS
- urgent or pressure wording: urgent, within 24 hours, account will be suspended, verify your account, action required

Notes: this is an offline triage aid. Indicators are reasons to look closer, not proof. A mail with no indicators can still be malicious. Header results are only as trustworthy as the server that wrote them. No link was opened and no attachment was run.
