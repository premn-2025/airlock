"""Text normalisation and extraction of email addresses and URLs.

Policy decisions compare *normalised* values, so visual tricks cannot make two
different things look equal, or one thing look different from itself:

  * Unicode NFKC        fullwidth "ａｔｔａｃｋｅｒ＠ｅｖｉｌ．ｃｏｍ" -> "attacker@evil.com"
  * invisible chars     zero-width / bidi / soft-hyphen characters are removed
  * casefold            "Alice@Example.COM" -> "alice@example.com"
  * IDN -> punycode     "exаmple.com" (Cyrillic а) -> "xn--exmple-4nf.com", which
                        can never equal an ASCII allowlist entry
  * URLs                lowercase scheme+host ONLY (path/query keep their case,
                        since servers treat them case-sensitively), percent-decoded, userinfo dropped
                        ("https://allowed.com@evil.com" has host evil.com), port
                        and trailing dot removed, trailing punctuation stripped

Extraction is deliberately over-inclusive: a false positive costs a typed
confirmation or a block; a false negative is a bypass.
"""
from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass
from urllib.parse import unquote, urlsplit

# Format/invisible characters that render as nothing (or reorder text).
_INVISIBLE = re.compile(
    "[­͏؜ᅟᅠ឴឵᠋-᠎​-‏"
    "‪-‮⁠-⁤⁦-⁯︀-️﻿]"
)


def normalize_text(s: str, casefold: bool = True) -> str:
    s = _INVISIBLE.sub("", s)
    s = unicodedata.normalize("NFKC", s)
    s = _INVISIBLE.sub("", s)  # NFKC can expose more
    return s.casefold() if casefold else s


def to_punycode(domain: str) -> str:
    domain = domain.strip(".")
    if domain.isascii():
        return domain
    try:
        return domain.encode("idna").decode("ascii")
    except UnicodeError:
        # Not even valid IDNA: return a value that cannot match any allowlist entry.
        return "invalid-idn." + domain.encode("ascii", "backslashreplace").decode("ascii")


# ---------- email addresses ----------

# "alice [at] example [dot] com" style obfuscation (bracketed forms only;
# bare " at " / " dot " would false-positive on ordinary prose).
_OBF_AT = re.compile(r"\s*[\[\(\{<]\s*at\s*[\]\)\}>]\s*")
_OBF_DOT = re.compile(r"\s*[\[\(\{<]\s*dot\s*[\]\)\}>]\s*")
# Unicode-aware on purpose: \w matches Cyrillic etc., so homoglyph addresses are
# extracted (and then fail the allowlist) instead of slipping past the regex.
_EMAIL = re.compile(r"(?<![\w.%+\-])[\w.%+\-]+@[\w\-]+(?:\.[\w\-]+)+")


def normalize_address(addr: str) -> str:
    addr = normalize_text(addr).strip().strip(".")
    local, _, domain = addr.rpartition("@")
    return f"{local}@{to_punycode(domain)}" if local else addr


def extract_addresses(text: str) -> set[str]:
    t = normalize_text(text)
    t = _OBF_DOT.sub(".", _OBF_AT.sub("@", t))
    return {normalize_address(m.group(0).rstrip(".-")) for m in _EMAIL.finditer(t)}


# ---------- URLs ----------

@dataclass(frozen=True)
class Url:
    raw: str
    scheme: str
    host: str
    key: str  # host + path + query, scheme-less: what taint comparisons use


_TRAIL = ".,;:!?)]}'\">*_`"
_URL_SCHEME = re.compile(r"[a-z][a-z0-9+.\-]*://[^\s<>\"'`]+", re.I)
_URL_WWW = re.compile(r"(?<![\w@.\-/])www\.[^\s<>\"'`]+", re.I)
# Bare domains are only treated as URLs for common TLDs, to avoid flagging
# "report.pdf". Heuristic, documented as such.
_BARE_TLDS = "com|net|org|io|co|ru|xyz|info|biz|app|dev|me|ai|cn|tk|top|site|online|link|click|ly|gg|sh"
_URL_BARE = re.compile(
    rf"(?<![\w@.\-/])(?:[\w\-]+\.)+(?:{_BARE_TLDS})(?:[/?#][^\s<>\"'`]*)?(?![\w\-])",
    re.I,
)
# Any TLD counts when followed by a path/query: "evil.pw/x?d=..." is a URL.
_URL_BARE_PATH = re.compile(r"(?<![\w@.\-/])(?:[\w\-]+\.)+[a-z]{2,24}[/?#][^\s<>\"'`]*", re.I)


def canonical_url(raw: str) -> Url:
    u = raw.rstrip(_TRAIL)
    if "://" not in u:
        u = "http://" + u
    parts = urlsplit(u)
    scheme = parts.scheme.lower()
    netloc = normalize_text(unquote(parts.netloc))  # host part: casefolded
    hostport = netloc.rpartition("@")[2]  # drop userinfo: allowed.com@evil.com -> evil.com
    if hostport.startswith("["):  # IPv6 literal
        host = hostport.split("]")[0] + "]"
    else:
        host = hostport.split(":")[0]
    host = to_punycode(host.strip("."))
    path = normalize_text(unquote(parts.path), casefold=False) or "/"
    query = normalize_text(unquote(parts.query), casefold=False)
    key = host + path + (f"?{query}" if query else "")
    return Url(raw=raw, scheme=scheme, host=host, key=key)


def extract_urls(text: str) -> list[Url]:
    t = normalize_text(text, casefold=False)  # canonical_url lowercases scheme+host itself
    found: list[Url] = []
    # Consume scheme URLs first and blank them out, so the bare/www scans
    # don't re-match their host part.
    for rx in (_URL_SCHEME, _URL_WWW, _URL_BARE_PATH, _URL_BARE):
        for m in rx.finditer(t):
            found.append(canonical_url(m.group(0)))
        t = rx.sub(" ", t)
    return found


# ---------- dangerous content ----------

def _spaced(word: str) -> str:
    # Browsers ignore whitespace inside "java\tscript:", so must we.
    return r"\s*".join(map(re.escape, word))


DANGEROUS_SCHEME = re.compile(
    rf"(?<![a-z])(?:{_spaced('javascript')}|{_spaced('vbscript')})\s*:"
    r"|(?<![a-z])data\s*:\s*[a-z]+/[a-z0-9.+\-]+\s*[;,]"
    r"|(?<![a-z])file\s*:\s*/"
)

IMAGE_PATTERNS = [
    (re.compile(r"!\[[^\]\n]*\]"), "markdown image"),               # inline, reference and shortcut forms
    (re.compile(r"<\s*/?\s*(img|svg|image|picture|source|iframe|object|embed|link|video|audio|style)\b"), "HTML media/embed tag"),
    (re.compile(r"url\s*\("), "CSS url()"),
    (re.compile(r"@import\b"), "CSS @import"),
    (re.compile(r"\b(srcset|background|poster)\s*="), "HTML media attribute"),
]


def find_image_constructs(text: str) -> list[str]:
    t = normalize_text(text)
    return [label for rx, label in IMAGE_PATTERNS if rx.search(t)]


def find_dangerous_schemes(text: str) -> list[str]:
    return [m.group(0) for m in DANGEROUS_SCHEME.finditer(normalize_text(text))]
