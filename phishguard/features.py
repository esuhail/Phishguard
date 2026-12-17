"""Turn a URL into a set of hashed feature indices.

This is the exact recipe the browser extension re-implements in JavaScript
(extension/model.js), so it is deliberately small and explicit:

1. canonicalise the URL (phishguard.urls.canonical), then lower-case it;
2. split it into host and rest (path + query);
3. emit tokens: character 3-5-grams of the host (prefix "h:") and of the rest
   ("p:"), plus a handful of structural tokens (TLD, scheme, counts bucketed);
4. hash each token with MurmurHash3 (32-bit, seed 0, UTF-8) into DIM buckets.

The model is a logistic regression over the *presence* of those buckets, so a
score is one bias plus a sum of weights: cheap enough to run on every link in
a page, entirely on the user's machine.
"""
from __future__ import annotations

import math
import re
from urllib.parse import urlsplit

from sklearn.utils import murmurhash3_32

from .urls import canonical

DIM = 1 << 18
NGRAMS = (3, 4, 5)
_IP = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")


def _bucket(n: int, edges: tuple[int, ...]) -> int:
    """Index of the first edge that n is below (len(edges) if none)."""
    for i, e in enumerate(edges):
        if n < e:
            return i
    return len(edges)


def tokens(url: str) -> list[str]:
    u = canonical(url).lower()
    parts = urlsplit(u)
    host = parts.hostname or ""
    rest = u[len(parts.scheme) + 3 + len(parts.netloc):]
    out: list[str] = []
    for prefix, text in (("h:", f"^{host}$"), ("p:", rest)):
        for n in NGRAMS:
            out.extend(prefix + text[i:i + n] for i in range(len(text) - n + 1))
    labels = host.split(".")
    digits = sum(ch in "0123456789" for ch in host)  # ASCII only, to match JS exactly
    out += [
        "s:" + parts.scheme,
        "t:" + labels[-1],
        "nl:" + str(_bucket(len(labels), (2, 3, 4, 5, 7))),
        "hl:" + str(_bucket(len(host), (10, 16, 24, 32, 48))),
        "pl:" + str(_bucket(len(rest), (1, 10, 30, 60, 120))),
        "hd:" + str(_bucket(digits, (1, 3, 6))),
        "hy:" + str(_bucket(host.count("-"), (1, 2, 4))),
    ]
    if _IP.match(host):
        out.append("f:ip")
    if "@" in parts.netloc:
        out.append("f:userinfo")
    if "xn--" in host:
        out.append("f:punycode")
    if parts.port:
        out.append("f:port")
    return out


def indices(url: str) -> list[int]:
    """Sorted, de-duplicated bucket indices for a URL."""
    return sorted({murmurhash3_32(t, seed=0, positive=True) % DIM for t in tokens(url)})


def entropy(s: str) -> float:
    if not s:
        return 0.0
    counts = {c: s.count(c) for c in set(s)}
    return -sum(v / len(s) * math.log2(v / len(s)) for v in counts.values())
