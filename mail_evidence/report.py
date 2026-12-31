from . import __version__
from .analyze import analyze_eml
import hashlib


def build_report(raw_bytes, source_name="message.eml", result=None):
    r = result if result is not None else analyze_eml(raw_bytes)
    L = ["# Mail evidence report", ""]
    L.append("- File: `%s`" % source_name)
    L.append("- Produced by: mail-evidence %s" % __version__)
    L.append("- File SHA-256: `%s`" % hashlib.sha256(raw_bytes).hexdigest())
    L.append("- Result: **%s**" % r["summary"])
    L += ["", "## Headers", ""]
    for k, v in r["headers"].items():
        L.append("- %s: %s" % (k, v or "(missing)"))
    L.append("- SPF / DKIM / DMARC (as written in the headers): %s" % (", ".join("%s=%s" % kv for kv in r["auth"].items()) or "not present"))
    if r.get("forwarded"):
        L.append("- Forwarded messages inside: %d (their own headers are checked too)" % r["forwarded"])
    span = r.get("received_span_hours")
    heading = "## Received chain (%d hops, newest first" % len(r["received"])
    if span is not None:
        heading += ", %.1f h from first to last" % span
    heading += ")"
    L += ["", heading, ""]
    L += ["%d. %s" % (i, h) for i, h in enumerate(r["received"], 1)] or ["(none)"]
    L += ["", "## Links (%d)" % len(r["links"]), ""]
    for l in r["links"]:
        text = l["text"] or ""
        if text.startswith("[") and text.endswith("]"):
            shown = " (%s)" % text[1:-1]
        elif text:
            shown = ' (shown as "%s")' % text
        else:
            shown = ""
        L.append("- %s%s%s" % (l["url"], shown, ("  <- " + "; ".join(l["notes"])) if l["notes"] else ""))
    if not r["links"]:
        L.append("(none)")
    L += ["", "## Remote images (%d)" % len(r["images"]), ""]
    for i in r["images"]:
        L.append("- %s" % i["url"])
    if not r["images"]:
        L.append("(none)")
    L += ["", "## Attachments (%d)" % len(r["attachments"]), ""]
    for a in r["attachments"]:
        L.append("- %s (%s), %d bytes, SHA-256 `%s`%s" % (a["filename"], a.get("declared_type", "type unknown"),
                                                        a["size"], a["sha256"],
                                                        ("  <- " + "; ".join(a["notes"])) if a["notes"] else ""))
    if not r["attachments"]:
        L.append("(none)")
    L += ["", "## Indicators", ""]
    L += ["- " + i for i in r["indicators"]] or ["(none)"]
    L += ["", "Notes: this is an offline triage aid. Indicators are reasons to look closer, not proof. A mail with no indicators can still be malicious. Header results are only as trustworthy as the server that wrote them. No link was opened and no attachment was run."]
    return "\n".join(L) + "\n"
