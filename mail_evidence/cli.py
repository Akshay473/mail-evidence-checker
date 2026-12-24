import argparse
import json
import sys
from email import policy
from email.parser import BytesParser

from . import __version__
from .report import build_report


def main(argv=None):
    p = argparse.ArgumentParser(prog="mail-evidence", description="Offline suspicious-mail report from a saved .eml file.")
    p.add_argument("--version", action="version", version=__version__)
    p.add_argument("eml", help="path to a .eml file")
    p.add_argument("--out", help="write the Markdown report here (default: print)")
    p.add_argument("--json", action="store_true",
                   help="print the findings as JSON instead of a Markdown report")
    p.add_argument("--fail-on-indicators", action="store_true",
                   help="exit 1 when any indicator is found, for use in a script")
    a = p.parse_args(argv)
    try:
        with open(a.eml, "rb") as f:
            raw = f.read()
    except OSError as e:
        print("error: %s" % e, file=sys.stderr)
        return 2
    msg = BytesParser(policy=policy.default).parsebytes(raw)
    if not any(msg.get(h) for h in ("From", "To", "Subject", "Date", "Received", "Message-ID",
                                    "Return-Path", "Authentication-Results", "MIME-Version")):
        print("error: %s has no mail headers, so it is not a saved message. Save the mail as "
              ".eml from your mail client and run it on that file." % a.eml, file=sys.stderr)
        return 2
    source = a.eml.replace("\\", "/").rsplit("/", 1)[-1]
    from .analyze import analyze_eml
    result = analyze_eml(raw)
    if a.json:
        import hashlib
        result["file"] = source
        result["file_sha256"] = hashlib.sha256(raw).hexdigest()
        result["tool"] = "mail-evidence %s" % __version__
        print(json.dumps(result, indent=2, sort_keys=True))
        return 1 if (a.fail_on_indicators and result["indicators"]) else 0
    text = build_report(raw, source, result)
    if a.out:
        with open(a.out, "w", encoding="utf-8") as f:
            f.write(text)
        print("wrote %s" % a.out)
    else:
        print(text, end="")
    if a.fail_on_indicators and result["indicators"]:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
