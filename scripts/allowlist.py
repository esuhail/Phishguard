"""Build the known-good allowlist and measure what it costs and buys.

Why: a URL model learns that "whatsapp" and "office365" in a hostname mean
phishing, because phishing pages impersonate exactly those brands. The real
brand sites are then flagged. Checking the top 1,000 most-visited sites (CrUX)
before the model fixes that, at the price of missing phishing hosted *on*
those sites (for example a phishing form on sites.google.com). Both effects
are measured here and written to reports/metrics.json.

Usage: PYTHONPATH=. python scripts/allowlist.py
"""
from __future__ import annotations

import gzip
import json
from pathlib import Path

import numpy as np
import pandas as pd

from phishguard.features import indices
from phishguard.urls import canonical, host, site

ALLOW_RANK = 1000


def allowed(h: str, sites: set[str]) -> bool:
    """True if host h is one of the allowlisted sites or a subdomain of one."""
    parts = h.split(".")
    return any(".".join(parts[i:]) in sites for i in range(len(parts) - 1))


def main() -> None:
    with gzip.open("data/raw/crux-current.csv.gz", "rt") as f:
        crux = pd.read_csv(f)
    sites = sorted({site(canonical(o)) for o in crux.loc[crux["rank"] <= ALLOW_RANK, "origin"]})
    Path("extension/allowlist.json").write_text(json.dumps(sites))

    m = json.loads(Path("extension/model.json").read_text())
    q = np.frombuffer(Path("extension/model.bin").read_bytes(), dtype=np.int8).astype(np.float64)
    score = lambda u: q[indices(u)].sum() * m["scale"] + m["bias"]
    s = set(sites)
    te = pd.read_csv("data/processed/test.csv.gz")
    pop = pd.read_csv("data/processed/popular_top10k.csv.gz")
    te["flag"] = te.url.map(score) >= m["threshold"]
    te["allow"] = te.host.map(lambda h: allowed(h, s))
    pop["flag"] = pop.url.map(score) >= m["threshold"]
    pop["allow"] = pop.url.map(lambda u: allowed(host(u), s))

    ph, be = te[te.label == 1], te[te.label == 0]
    res = {
        "model": "hashed n-grams + top-1k allowlist (ships)",
        "recall": round((ph.flag & ~ph.allow).mean(), 4),
        "fpr": round((be.flag & ~be.allow).mean(), 4),
        "fpr_top10k_sites": round((pop.flag & ~pop.allow).mean(), 4),
        "allowlist_sites": len(sites),
        "phish_missed_because_allowlisted": int((ph.flag & ph.allow).sum()),
        "top10k_still_flagged": pop.loc[pop.flag & ~pop.allow, "url"].tolist(),
    }
    path = Path("reports/metrics.json")
    metrics = json.loads(path.read_text())
    metrics["results"] = [r for r in metrics["results"] if "allowlist" not in r["model"]] + [res]
    path.write_text(json.dumps(metrics, indent=2))
    print(json.dumps(res, indent=2))
    print("allowlisted phishing hosts:", ph.loc[ph.flag & ph.allow, "host"].value_counts().head(8).to_dict())


if __name__ == "__main__":
    main()
