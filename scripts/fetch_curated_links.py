"""Collect benign URLs *with paths* from human-curated "awesome" lists on GitHub.

Why: popularity lists (CrUX) only give homepages, while phishing URLs nearly
always have paths. Training on homepages vs. deep links teaches a model that
"has a path" means phishing. Real links that people curate (docs pages, blog
posts, tools) give the benign class realistic paths.

Usage: python scripts/fetch_curated_links.py data/raw/curated_links.csv
"""
import csv
import re
import sys
import urllib.request
from concurrent.futures import ThreadPoolExecutor

INDEX = "https://raw.githubusercontent.com/sindresorhus/awesome/main/readme.md"
LINK = re.compile(r"\]\((https?://[^)\s]+)\)")
REPO = re.compile(r"^https://github\.com/([\w.-]+)/([\w.-]+)/?(?:#.*)?$")
SKIP_HOSTS = ("github.com", "raw.githubusercontent.com", "img.shields.io", "badge", "travis-ci", "gitter.im")


def get(url: str) -> str:
    try:
        with urllib.request.urlopen(url, timeout=20) as r:
            return r.read().decode("utf-8", "replace")
    except Exception:
        return ""


def readme(owner: str, repo: str) -> str:
    for branch in ("main", "master"):
        for name in ("README.md", "readme.md", "Readme.md"):
            text = get(f"https://raw.githubusercontent.com/{owner}/{repo}/{branch}/{name}")
            if text:
                return text
    return ""


def main(out: str) -> None:
    repos = {m.groups() for u in LINK.findall(get(INDEX)) if (m := REPO.match(u))}
    print(f"{len(repos)} lists", file=sys.stderr)
    urls: dict[str, str] = {}
    with ThreadPoolExecutor(16) as pool:
        for (owner, repo), text in zip(repos, pool.map(lambda r: readme(*r), repos)):
            for u in LINK.findall(text):
                u = u.rstrip(".,;")
                host = u.split("/")[2].lower()
                if any(s in host for s in SKIP_HOSTS):
                    continue
                urls.setdefault(u, f"{owner}/{repo}")
    with open(out, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["url", "source_list"])
        w.writerows(urls.items())
    print(f"{len(urls)} urls", file=sys.stderr)


if __name__ == "__main__":
    main(sys.argv[1])
