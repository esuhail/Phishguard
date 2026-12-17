"""Turn the OpenPhish public feed's git history into one CSV of URLs with first-seen dates.

The feed repo (github.com/openphish/public_feed) overwrites feed.txt every few
hours; each commit is a snapshot. Walking the history oldest-first and keeping
the first commit date for each added line gives every URL the feed has ever
listed, with when it appeared, which is what the time-based split needs.

Usage:
  git clone https://github.com/openphish/public_feed data/raw/openphish-repo
  python scripts/export_openphish.py data/raw/openphish-repo data/raw/openphish_history.csv
"""
import csv
import subprocess
import sys


def main(repo: str, out: str) -> None:
    log = subprocess.run(
        ["git", "-C", repo, "log", "--reverse", "--format=@@DATE %cI", "-p", "--", "feed.txt"],
        capture_output=True, text=True, check=True,
    ).stdout
    first_seen: dict[str, str] = {}
    date = ""
    for line in log.splitlines():
        if line.startswith("@@DATE "):
            date = line[7:].strip()
        elif line.startswith("+") and not line.startswith("+++"):
            url = line[1:].strip()
            if url:
                first_seen.setdefault(url, date)
    with open(out, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["url", "first_seen"])
        w.writerows(first_seen.items())
    print(f"{len(first_seen)} urls", file=sys.stderr)


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
