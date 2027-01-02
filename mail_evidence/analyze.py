"""Analyse a saved .eml file. Offline only: never opens links or attachments."""
import hashlib
import ipaddress
import re
from email import policy
from email.parser import BytesParser
from datetime import timezone
from email.utils import getaddresses, parseaddr, parsedate_to_datetime
from html.parser import HTMLParser
from urllib.parse import urlparse

SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly", "rebrand.ly", "cutt.ly"}
RISKY_EXT = {".exe", ".scr", ".bat", ".cmd", ".com", ".js", ".vbs", ".jar", ".msi", ".ps1", ".lnk",
             ".iso", ".img", ".hta", ".docm", ".xlsm", ".pptm", ".zip", ".rar", ".7z"}
DOC_EXT = {".pdf", ".doc", ".docx", ".xls", ".xlsx", ".txt", ".jpg", ".png"}
# Declared types that mean "this is a program", whatever the file is called.
EXECUTABLE_TYPES = {"application/x-msdownload", "application/x-dosexec", "application/x-executable",
                    "application/vnd.microsoft.portable-executable", "application/x-msdos-program",
                    "application/x-sh", "application/java-archive", "application/x-mach-binary"}
URGENT = ["urgent", "immediately", "within 24 hours", "account will be suspended", "account suspended",
          "verify your account", "confirm your password", "password expires", "final notice",
          "action required", "act now", "unusual sign-in", "unusual activity"]
# Whole words only: "insurgent" is not "urgent" and "react now" is not "act now".
URGENT_RE = [(w, re.compile(r"(?<![a-z0-9])" + re.escape(w) + r"(?![a-z0-9])", re.I)) for w in URGENT]
URL_RE = re.compile(r"https?://[^\s<>\"')]+", re.I)
# A domain written without a scheme, as phishing mails often show it
# ("paypal.com/verify") while the link goes somewhere else.
BARE_HOST_RE = re.compile(r"\b((?:[a-z0-9][a-z0-9-]*\.)+[a-z]{2,})(?:/[^\s<>\"')]*)?" , re.I)


# Text-direction control characters have no business in an attachment name.
# A right-to-left override makes a file display one extension while carrying
# another: "invoice" + U+202E + "fdp.exe" is shown as "invoiceexe.pdf".
BIDI_CONTROLS = set("\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069")


class _Links(HTMLParser):
    def __init__(self):
        super().__init__()
        self.links = []  # (href, visible text)
        self.scripts = []  # src of each <script>, empty for an inline one
        self.images = []  # src of each <img>
        self._href = None
        self._text = []

    def _flush(self):
        if self._href is not None:
            self.links.append((self._href, "".join(self._text).strip()))
            self._href = None
            self._text = []

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == "a":
            # A link with no closing tag must not swallow the next one.
            self._flush()
            self._href = attrs.get("href")
            self._text = []
        elif tag == "img" and attrs.get("src"):
            # A remote image is fetched the moment the mail is opened, which is
            # how a tracking pixel learns the mail was read.
            self.images.append(attrs["src"])
        elif tag == "script":
            # A script in a mail body has no purpose in a real message, and a
            # script src is a remote fetch the reader never sees.
            self.scripts.append(attrs.get("src") or "")
        elif tag == "area" and attrs.get("href"):
            # An image map's clickable region: as invisible in the rendered
            # mail as a form target, and it is a link all the same.
            self.links.append((attrs["href"], "[area href]"))
        elif tag == "form" and attrs.get("action"):
            # Where a form posts is a common payload path and is invisible in
            # the rendered mail, so it is checked like a link.
            self.links.append((attrs["action"], "[form action]"))
        elif tag in ("iframe", "frame") and attrs.get("src"):
            self.links.append((attrs["src"], "[frame source]"))
        elif tag == "base" and attrs.get("href"):
            # A base href changes where every relative link in the mail points,
            # so it is worth reporting on its own.
            self.links.append((attrs["href"], "[base href]"))
        elif tag == "meta" and (attrs.get("http-equiv") or "").lower() == "refresh":
            # <meta http-equiv="refresh" content="0;url=http://..."> redirects the
            # reader without any link they can see.
            content = attrs.get("content") or ""
            m = re.search(r"url\s*=\s*([^;\s]+)", content, re.I)
            if m:
                self.links.append((m.group(1).strip("'\""), "[meta refresh]"))

    def handle_data(self, data):
        if self._href is not None:
            self._text.append(data)

    def handle_endtag(self, tag):
        if tag == "a":
            self._flush()


def domain_of_addr(value):
    addr = parseaddr(value or "")[1]
    return addr.rsplit("@", 1)[1].lower() if "@" in addr else ""


def host_of_url(url):
    try:
        return (urlparse(url).hostname or "").lower()
    except ValueError:
        return ""


def registrable(host):
    """Crude last-two-labels domain. Not the public suffix list (see README limits)."""
    parts = host.split(".")
    return ".".join(parts[-2:]) if len(parts) >= 2 else host


def parse_auth_results(msg):
    out = {}
    for h in msg.get_all("Authentication-Results", []):
        for name in ("spf", "dkim", "dmarc"):
            m = re.search(r"\b%s=(\w+)" % name, str(h), re.I)
            if m and name not in out:
                out[name] = m.group(1).lower()
    return out


def _scripts_in(host):
    """The writing systems a host name uses, so a mixed one can be named."""
    names = {}
    for ch in host:
        if ord(ch) < 128:
            names["latin"] = True
        elif "\u0400" <= ch <= "\u04ff":
            names["cyrillic"] = True
        elif "\u0370" <= ch <= "\u03ff":
            names["greek"] = True
        elif "\u0590" <= ch <= "\u05ff":
            names["hebrew"] = True
        elif "\u0600" <= ch <= "\u06ff":
            names["arabic"] = True
        else:
            names["other"] = True
    return set(names)


def analyze_link(href, text):
    notes = []
    host = host_of_url(href)
    if not host:
        return notes
    try:
        ipaddress.ip_address(host)
        notes.append("link goes to a raw IP address")
    except ValueError:
        pass
    if host in SHORTENERS:
        notes.append("link uses a URL shortener")
    if host.startswith("xn--") or ".xn--" in host:
        notes.append("link host uses punycode (possible look-alike characters)")
    if any(ord(ch) > 127 for ch in host):
        # A host written in Unicode rather than punycode: "pаypal.com" with a
        # Cyrillic а looks identical to the real domain in a rendered mail.
        scripts = _scripts_in(host)
        named = sorted(scripts - {"other"})
        if "latin" in scripts and len(named) > 1:
            notes.append("link host mixes scripts (%s) and has non-ASCII characters "
                         "(possible look-alike characters)" % ", ".join(named))
        else:
            notes.append("link host has non-ASCII characters (possible look-alike characters)")
    if "@" in href.split("//", 1)[-1].split("/", 1)[0]:
        notes.append("link contains user@host trick")
    if href.lower().startswith("http://"):
        notes.append("link is not HTTPS")
    target = urlparse(href).path.rsplit("/", 1)[-1].lower()
    if "." in target:
        ext = "." + target.rsplit(".", 1)[1]
        parts = target.split(".")
        if len(parts) > 2 and "." + parts[-2] in DOC_EXT and ext in RISKY_EXT:
            notes.append("link points to a file with a double extension (%s)" % target)
        elif ext in RISKY_EXT:
            notes.append("link points to a file with a risky extension (%s)" % ext)
    shown = URL_RE.search(text or "")
    shown_host = host_of_url(shown.group(0)) if shown else ""
    if not shown_host:
        bare = BARE_HOST_RE.search(text or "")
        if bare:
            shown_host = bare.group(1).lower()
    if shown_host and registrable(shown_host) != registrable(host):
        notes.append("visible text shows %s but link goes to %s" % (shown_host, host))
    return notes


def part_text(part):
    """Text of a part, without crashing on a charset Python does not know.

    Real mail often declares charsets like unknown-8bit or an X- name. The
    email package raises LookupError for those, which used to take the whole
    run down. Returns (text, declared_charset_or_None).
    """
    charset = part.get_content_charset()
    try:
        return part.get_content(), None
    except (LookupError, UnicodeDecodeError, KeyError, AssertionError):
        data = part.get_payload(decode=True) or b""
        return data.decode("utf-8", "replace"), charset or "unknown"


BRANDS = ("paypal", "microsoft", "google", "amazon", "apple", "bank", "netflix")


def received_times(received_headers):
    """Parse the timestamp at the end of each Received header, newest first."""
    out = []
    for h in received_headers:
        if ";" not in h:
            continue
        stamp = h.rsplit(";", 1)[1].strip()
        try:
            when = parsedate_to_datetime(stamp)
        except (TypeError, ValueError):
            continue
        if when is None:
            continue
        if when.tzinfo is None:
            when = when.replace(tzinfo=timezone.utc)
        out.append(when)
    return out


def header_indicators(from_header, reply_to, return_path, prefix=""):
    """Domain and display-name checks for one set of headers."""
    out = []
    from_dom = domain_of_addr(from_header)
    rt_dom = domain_of_addr(reply_to)
    ret_dom = domain_of_addr(return_path)
    if rt_dom and from_dom and rt_dom != from_dom:
        out.append("%sReply-To domain (%s) differs from From domain (%s)" % (prefix, rt_dom, from_dom))
    if ret_dom and from_dom and ret_dom != from_dom:
        out.append("%sReturn-Path domain (%s) differs from From domain (%s)" % (prefix, ret_dom, from_dom))
    from_addr = parseaddr(from_header or "")[1]
    if from_addr and "@" not in from_addr:
        # A From that is a bare name and not an address: every comparison here
        # is skipped, and a mail client shows something it cannot reply to.
        out.append("%sFrom address (%s) has no domain, so it cannot be compared with "
                   "Reply-To or Return-Path" % (prefix, from_addr))
    name = parseaddr(from_header or "")[0].lower()
    for brand in BRANDS:
        if brand in name and brand not in from_dom:
            out.append("%sdisplay name mentions '%s' but sender domain is %s"
                       % (prefix, brand, from_dom or "unknown"))
            break
    return out


def analyze_eml(raw_bytes):
    msg = BytesParser(policy=policy.default).parsebytes(raw_bytes)
    r = {"headers": {}, "auth": {}, "received": [], "links": [], "attachments": [],
         "images": [], "indicators": [], "forwarded": 0}
    ind = r["indicators"]
    for h in ("From", "To", "Reply-To", "Return-Path", "Subject", "Date", "Message-ID"):
        r["headers"][h] = str(msg.get(h, "")) if msg.get(h) is not None else ""
    r["received"] = [" ".join(str(x).split()) for x in msg.get_all("Received", [])]
    r["auth"] = parse_auth_results(msg)

    ind.extend(header_indicators(r["headers"]["From"], r["headers"]["Reply-To"],
                                 r["headers"]["Return-Path"]))
    for k, v in r["auth"].items():
        if v not in ("pass", "none"):
            ind.append("%s result in headers is '%s'" % (k.upper(), v))
    if not r["auth"]:
        ind.append("no Authentication-Results header found (SPF/DKIM/DMARC unknown)")
    if not r["headers"]["Message-ID"]:
        ind.append("no Message-ID header")
    times = received_times(r["received"])
    r["received_span_hours"] = None
    if len(times) >= 2:
        span = max(times) - min(times)
        hours = span.total_seconds() / 3600.0
        r["received_span_hours"] = round(hours, 1)
        if hours >= 6:
            ind.append("message took %.1f hours between the first and last server hop" % hours)

    body_text, seen = [], set()
    for part in msg.walk():
        ctype = part.get_content_type()
        fname = part.get_filename()
        if fname:
            decoded = part.get_payload(decode=True)
            if decoded is None:
                ind.append("attachment %s: body could not be decoded (broken encoding)" % fname)
                decoded = b""
            data = decoded
            ext = ("." + fname.rsplit(".", 1)[1].lower()) if "." in fname else ""
            declared = part.get_content_type()
            att = {"filename": fname, "size": len(data), "sha256": hashlib.sha256(data).hexdigest(),
                   "declared_type": declared, "notes": []}
            if declared in EXECUTABLE_TYPES and ext in DOC_EXT:
                att["notes"].append("declared as %s but named %s" % (declared, ext))
            if ext in RISKY_EXT:
                att["notes"].append("risky file type (%s)" % ext)
            if "/" in fname:
                # Some clients send the sender's own path, which says where the
                # file sat on their machine and is not the name of the file.
                att["notes"].append("attachment name is a full path; the file name is %s"
                                    % fname.rsplit("/", 1)[-1])
            elif re.match(r"^[A-Za-z]:", fname):
                # A Windows path arrives with its separators eaten by the header
                # parser, so only the drive letter is left to recognise it by.
                att["notes"].append("attachment name starts with a drive letter, so it is "
                                    "probably a full path from the sender's machine")
            hidden = sorted({ch for ch in fname if ch in BIDI_CONTROLS})
            if hidden:
                att["notes"].append(
                    "filename contains a text-direction character (%s), so it displays "
                    "differently from how it is stored"
                    % ", ".join("U+%04X" % ord(ch) for ch in hidden))
            parts = fname.lower().split(".")
            if len(parts) > 2 and "." + parts[-2] in DOC_EXT and "." + parts[-1] in RISKY_EXT:
                att["notes"].append("double extension")
            for n in att["notes"]:
                ind.append("attachment %s: %s" % (fname, n))
            r["attachments"].append(att)
        elif ctype == "text/plain":
            t, bad_charset = part_text(part)
            if bad_charset:
                ind.append("body declares an unsupported charset (%s); read as raw bytes" % bad_charset)
            body_text.append(t)
            for u in URL_RE.findall(t):
                if u not in seen:
                    seen.add(u)
                    r["links"].append({"url": u, "text": "", "notes": analyze_link(u, "")})
        elif ctype == "message/rfc822":
            inner = part.get_payload()
            if isinstance(inner, list):
                inner = inner[0] if inner else None
            if inner is not None:
                r["forwarded"] = r.get("forwarded", 0) + 1
                ind.extend(header_indicators(str(inner.get("From", "")),
                                             str(inner.get("Reply-To", "")),
                                             str(inner.get("Return-Path", "")),
                                             prefix="forwarded message: "))
        elif ctype == "text/html":
            t, bad_charset = part_text(part)
            if bad_charset:
                ind.append("body declares an unsupported charset (%s); read as raw bytes" % bad_charset)
            body_text.append(re.sub(r"<[^>]+>", " ", t))
            p = _Links()
            p.feed(t)
            if p.scripts:
                remote = [u for u in p.scripts if u]
                note = "the HTML body carries %d script tag%s, which a mail never needs" % (
                    len(p.scripts), "" if len(p.scripts) == 1 else "s")
                if remote:
                    note += " (from %s)" % ", ".join(sorted(set(remote)))
                ind.append(note)
            seen_images = {i["url"] for i in r["images"]}
            for src in p.images:
                url = src.strip()
                if url.startswith("//"):
                    url = "http:" + url
                if not url.lower().startswith(("http://", "https://")) or url in seen_images:
                    continue
                seen_images.add(url)
                r["images"].append({"url": url, "host": host_of_url(url)})
            for src in p.scripts:
                if src and src.lower().startswith(("http://", "https://")):
                    r["links"].append({"url": src, "text": "[script src]",
                                       "notes": analyze_link(src, "")})
            for href, text in p.links:
                if not href:
                    continue
                url = href.strip()
                # A mail has no page for a protocol-relative link to inherit a
                # scheme from, so check it as http: that is the weaker case.
                if url.startswith("//"):
                    url = "http:" + url
                if url.lower().startswith("data:"):
                    # A page carried inside the link itself: nothing to resolve
                    # and nothing to check, which is why it is worth saying.
                    if url not in seen:
                        seen.add(url)
                        short = url[:60] + ("..." if len(url) > 60 else "")
                        r["links"].append({"url": short, "text": text or "[data: link]",
                                           "notes": ["link carries its own page as a data: URI"]})
                    continue
                if url.lower().startswith(("http://", "https://")) and url not in seen:
                    seen.add(url)
                    r["links"].append({"url": url, "text": text, "notes": analyze_link(url, text)})
    for l in r["links"]:
        for n in l["notes"]:
            ind.append("link %s: %s" % (l["url"], n))
    if r["images"]:
        hosts = sorted({i["host"] for i in r["images"] if i["host"]})
        ind.append("the body loads %d remote image%s from %s (they are fetched when the "
                   "mail is opened, which is how a tracking pixel works)"
                   % (len(r["images"]), "" if len(r["images"]) == 1 else "s",
                      ", ".join(hosts) or "an unnamed host"))
        for i in r["images"]:
            host = i["host"]
            if not host:
                continue
            try:
                ipaddress.ip_address(host)
                ind.append("image %s: image comes from a raw IP address" % i["url"])
            except ValueError:
                pass
    blob = (r["headers"]["Subject"] + " " + " ".join(body_text)).lower()
    found = [w for w, pattern in URGENT_RE if pattern.search(blob)]
    r["urgent_words"] = found
    if found:
        ind.append("urgent or pressure wording: " + ", ".join(found))
    n = len(ind)
    r["summary"] = "no indicators found" if n == 0 else "%d indicator%s found" % (n, "" if n == 1 else "s")
    return r
