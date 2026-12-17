"""Build train/val/test splits from the raw sources.

Splits are chosen to measure what matters for a browser warning:
- Phishing is split by *time* (first seen in the OpenPhish feed): train on the
  past, test on the most recent months. Random splits leak: the same campaign
  appears on both sides and scores look far better than reality.
- Benign URLs have no dates, so they are split by *site* (registrable domain):
  no site appears in two splits.
- The CrUX top-10k origins are held out of everything as a separate check that
  popular sites are not flagged.

Usage: python scripts/build_dataset.py
"""
from __future__ import annotations

import gzip
import random
from pathlib import Path

import pandas as pd

from phishguard.urls import canonical, host, site

RAW = Path("data/raw")
OUT = Path("data/processed")
VAL_FROM, TEST_FROM = "2026-06-01", "2026-09-01"
PER_HOST_CAP = 3       # phishing URLs kept per hostname (stops one campaign dominating)
PER_SITE_CAP = 30      # curated links kept per site (stops youtube.com dominating)
CRUX_SAMPLE = 150_000  # popular origins (beyond the top 10k) used as benign homepages
SEED = 7


def split_of_site(s: str) -> str:
    r = random.Random(f"{SEED}:{s}").random()
    return "train" if r < 0.7 else "val" if r < 0.85 else "test"


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)

    # ---- phishing: OpenPhish feed history, split by first-seen date ----
    p = pd.read_csv(RAW / "openphish_history.csv")
    p["url"] = p["url"].map(canonical)
    p = p.drop_duplicates("url").sort_values("first_seen")
    p["host"] = p["url"].map(host)
    p = p.groupby("host", sort=False).head(PER_HOST_CAP)
    p["split"] = "train"
    p.loc[p.first_seen >= VAL_FROM, "split"] = "val"
    p.loc[p.first_seen >= TEST_FROM, "split"] = "test"
    seen_hosts = set(p.loc[p.split == "train", "host"])
    p["new_host"] = ~p["host"].isin(seen_hosts)
    p["label"] = 1
    p["source"] = "openphish"

    # ---- benign: curated deep links + popular origins, split by site ----
    c = pd.read_csv(RAW / "curated_links.csv")
    c["url"] = c["url"].map(canonical)
    c = c.drop_duplicates("url")
    c["site"] = c["url"].map(site)
    c = c.sample(frac=1, random_state=SEED).groupby("site", sort=False).head(PER_SITE_CAP)
    c["source"] = "curated"

    with gzip.open(RAW / "crux-current.csv.gz", "rt") as f:
        crux = pd.read_csv(f)
    top10k = crux[crux["rank"] <= 10_000]
    rest = crux[crux["rank"] > 10_000].sample(CRUX_SAMPLE, random_state=SEED)
    r = pd.DataFrame({"url": rest["origin"].map(canonical), "source": "crux"})
    r["site"] = r["url"].map(site)

    b = pd.concat([c[["url", "site", "source"]], r], ignore_index=True).drop_duplicates("url")
    b["split"] = b["site"].map(split_of_site)
    b["host"] = b["url"].map(host)
    b["label"] = 0
    b["new_host"] = True
    # A phishing URL that is also in a benign source is ambiguous; drop it from both.
    clash = set(p.url) & set(b.url)
    p, b = p[~p.url.isin(clash)], b[~b.url.isin(clash)]

    cols = ["url", "label", "split", "source", "host", "new_host"]
    data = pd.concat([p.assign(site=p["url"].map(site))[cols], b[cols]], ignore_index=True)
    for name, part in data.groupby("split"):
        part.drop(columns="split").to_csv(OUT / f"{name}.csv.gz", index=False)
        print(name, len(part), part.label.mean().round(3))

    pop = pd.DataFrame({"url": top10k["origin"].map(canonical), "rank": top10k["rank"]})
    pop.to_csv(OUT / "popular_top10k.csv.gz", index=False)
    print("popular", len(pop), "clashes dropped", len(clash))


if __name__ == "__main__":
    main()
