import argparse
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
    text = build_report(raw, a.eml.replace("\\", "/").rsplit("/", 1)[-1])
    if a.out:
        with open(a.out, "w", encoding="utf-8") as f:
            f.write(text)
        print("wrote %s" % a.out)
    else:
        print(text, end="")
    return 0


if __name__ == "__main__":
    sys.exit(main())
