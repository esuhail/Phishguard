"""URL normalisation shared by training, evaluation and (mirrored in JS) the extension.

Every URL goes through `canonical()` before it is featurised, in training and at
inference, so formatting quirks of one data source can't become a signal. For
example, the phishing feed writes homepages as "https://x.com/" while the
popularity list writes "https://x.com"; without canonicalising, "ends with /"
would look like a phishing feature.
"""
from __future__ import annotations

from urllib.parse import urlsplit, urlunsplit

import tldextract

# include_psl_private_domains: abc.pages.dev and xyz.pages.dev are different
# owners, so "pages.dev" must not be treated as one site. No network fetch: use
# the suffix list snapshot bundled with tldextract so results are reproducible.
_extract = tldextract.TLDExtract(suffix_list_urls=(), include_psl_private_domains=True)


def canonical(url: str) -> str:
    """Lower-case scheme and host, drop default ports, fragments and a bare '/' path."""
    url = url.strip()
    if "://" not in url:
        url = "http://" + url
    parts = urlsplit(url)
    scheme = parts.scheme.lower()
    host = (parts.hostname or "").lower().rstrip(".")
    # Browsers hand us internationalised hosts in punycode (xn--...), so do the same
    # here; the JS side then sees identical strings.
    try:
        host = host.encode("idna").decode("ascii")
    except UnicodeError:
        pass
    port = parts.port
    netloc = host
    if parts.username:
        # Keep userinfo: "https://paypal.com@evil.example" is a classic trick.
        netloc = f"{parts.username}@{netloc}"
    if port and not ((scheme == "http" and port == 80) or (scheme == "https" and port == 443)):
        netloc = f"{netloc}:{port}"
    path = parts.path if parts.path not in ("", "/") else ""
    return urlunsplit((scheme, netloc, path, parts.query, ""))


def host(url: str) -> str:
    return (urlsplit(url).hostname or "").lower()


def site(url: str) -> str:
    """Registrable domain ("site"), aware of private suffixes like pages.dev."""
    h = host(url)
    e = _extract(h)
    return e.top_domain_under_public_suffix or h
