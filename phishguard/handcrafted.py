"""Classic hand-made URL features, used only for the LightGBM comparison model."""
from __future__ import annotations

from urllib.parse import urlsplit

from .features import entropy
from .urls import canonical

BRANDS = ("paypal", "apple", "microsoft", "office", "outlook", "amazon", "netflix", "bank", "wells", "chase",
          "facebook", "instagram", "whatsapp", "google", "coinbase", "metamask", "binance", "usps", "dhl", "fedex")
WORDS = ("login", "signin", "verify", "account", "secure", "update", "wallet", "support", "confirm", "billing")
HOSTING = ("pages.dev", "vercel.app", "github.io", "webflow.io", "weebly.com", "blogspot.com", "workers.dev",
           "weeblysite.com", "godaddysites.com", "r2.dev", "netlify.app", "azurewebsites.net", "firebaseapp.com")

NAMES = ["len", "host_len", "rest_len", "n_labels", "host_digits", "host_hyphens", "host_entropy", "rest_entropy",
         "https", "ip", "userinfo", "punycode", "port", "brand_in_host", "brand_in_rest", "words", "hosting",
         "n_params", "n_slashes", "pct_encoded"]


def row(url: str) -> list[float]:
    u = canonical(url).lower()
    p = urlsplit(u)
    host = p.hostname or ""
    rest = u[len(p.scheme) + 3 + len(p.netloc):]
    return [
        len(u), len(host), len(rest), host.count(".") + 1,
        sum(c.isdigit() for c in host), host.count("-"), entropy(host), entropy(rest),
        p.scheme == "https", host.replace(".", "").isdigit(), "@" in p.netloc, "xn--" in host, bool(p.port),
        any(b in host for b in BRANDS), any(b in rest for b in BRANDS), sum(w in u for w in WORDS),
        any(host.endswith(h) for h in HOSTING), rest.count("&") + ("?" in rest), rest.count("/"), rest.count("%"),
    ]
