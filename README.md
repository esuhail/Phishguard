# PhishGuard

A Chrome extension that warns you before you open a link that looks like phishing.
The classifier is trained in Python and runs **entirely inside the browser**: no URL
you visit or check is sent anywhere, so there is no server, no API key and no rate limit.

It looks only at the URL (no page download), so it can score every link on a page
before you click: about **0.1 ms per URL** in JavaScript.

**Try it:** [esuhail.github.io/Phishguard](https://esuhail.github.io/Phishguard/) runs the same model in a web page:
paste a link to see its risk and which parts of the address drove the score.

<img src="docs/demo.png" alt="The demo page flagging a workers.dev link as phishing" width="600">

## Results

Tested on phishing URLs first reported **after** the training data ends
(Sept to Dec 2026) and on benign sites that never appeared in training.
The warning threshold was fixed on a separate validation month range so that 1% of
benign validation URLs would be flagged.

| Model | ROC-AUC | Phishing caught | Benign flagged | Top-10k sites flagged |
|---|---|---|---|---|
| Logistic regression, 20 hand-made features | 0.949 | 64.9% | 1.07% | 0.05% |
| LightGBM, same 20 features | 0.960 | 74.2% | 0.98% | 0.09% |
| **Hashed character n-grams, logistic regression (int8)** | **0.986** | **85.2%** | **0.74%** | 0.13% |
| **...plus top-1k site allowlist (what ships)** | | **85.2%** | **0.69%** | **0.08%** |
| Same n-gram model on a *random* split (leaky) | 0.991 | 90.0% | 0.97% | |

Test set: 72,330 URLs, of which 43,325 phishing; 99% of those phishing URLs are on
hostnames never seen in training. Full numbers: [`reports/metrics.json`](reports/metrics.json).

What the table says:
- **Character n-grams beat hand-made features by 11 points of recall** at a lower false-positive
  rate. The hand features (length, digits, "login" in the URL...) are what most tutorials use.
- **A random split overstates recall by about 5 points.** Phishing campaigns reuse templates for
  weeks; a random split puts the same campaign in train and test. Splitting by time is what the
  extension actually faces.
- **About 1 in 7 phishing URLs still gets through.** This is a second layer, not a replacement for
  Chrome's Safe Browsing.

## How the evaluation is built

| Data | Source | Size |
|---|---|---|
| Phishing | Full history of the [OpenPhish public feed](https://github.com/openphish/public_feed) (Oct 2024 to Dec 2026), with the date each URL first appeared | 419k URLs, capped at 3 per hostname |
| Benign, deep links | Links people curated in 674 "awesome" lists on GitHub | 73k URLs, capped at 30 per site |
| Benign, popular sites | [Chrome UX Report top 1M origins](https://github.com/zakird/crux-top-lists) | 150k sampled |
| Popular-site check | CrUX top 10k origins, never used in training | 10k |

Decisions that keep the numbers honest:
- **Phishing is split by date** (train before June 2026, validate June to Aug, test Sept to Dec);
  **benign is split by site**, so no site is on both sides.
- **Every URL is canonicalised first** (`phishguard/urls.py`). The phishing feed writes `x.com/`
  and the popularity list writes `x.com`; without this, "ends in a slash" became a perfect
  phishing feature.
- **Benign data includes deep links.** Popularity lists only have homepages, while half of phishing
  URLs have paths; training on homepages alone teaches "has a path = phishing".
- **Hosting platforms count as separate owners** (`abc.pages.dev` is not `xyz.pages.dev`), using the
  private section of the Public Suffix List.

## A false-positive problem, and the fix

The model learns that brand names in a hostname are suspicious, because phishing pages
impersonate exactly those brands. Before the allowlist it flagged the real
`web.whatsapp.com`, `outlook.office365.com` and `steamcommunity.com`. Checking the
818 sites in the CrUX top 1,000 before the model removes those; on the test set it cost
**no** caught phishing. The popular origins still flagged afterwards are mostly
spam-looking hosts that are popular for the wrong reasons (`st01.bridalgown.work`,
`fg-50k-cash-transfer.blogspot.com`).

## How it works

```
Python (training)                         Browser (extension)
-----------------                         -------------------
urls.canonical  ─┐                        model.js canonical   (same rules)
features.tokens  ├─ hashed 3-5-grams  ─►  model.js tokens      (same tokens)
murmurhash3_32  ─┘   into 2^18 buckets    murmur3              (same hash)
LogisticRegression ─► int8 weights ─────► model.bin (256 KB) + allowlist.json
```

- **Features:** character 3-, 4- and 5-grams of the hostname and of the path/query (separate
  namespaces), plus a few structural tokens (TLD, scheme, label count, IP host, `user@host`,
  punycode, port). Each token is hashed into one of 2^18 buckets, so there is no vocabulary to ship.
- **Model:** logistic regression, so a score is a bias plus a sum of weights. Weights are stored as
  int8 (256 KB); the table above is measured on the quantised weights, not the float ones.
- **Parity:** `tests/vectors.json` holds bucket indices and scores computed in Python for 55 URLs
  (including punycode, `user@host` and odd ports). `tests/test_parity.mjs` checks the JavaScript
  gives identical results, and CI runs it on every push.
- **Extension:** the service worker loads the model once; a content script sends each page's
  links in batches, marks risky ones, and asks before opening them. The toolbar badge shows `!`
  when the page you're on looks like phishing, and the popup checks any pasted URL.

## Limitations

- **URL only.** A phishing page on a clean-looking URL, or on an allowlisted site (a form on
  `sites.google.com`), is not caught. Page content and visual similarity would need a different model.
- **One phishing feed, with label noise.** OpenPhish has its own collection biases, and some of its
  "phishing" entries are harmless student UI clones (a "Netflix clone" on github.io). The model learns
  to flag those too.
- **Benign data leans technical** (awesome lists link to docs, tools and blogs). Banking and
  shopping deep links are under-represented, so false positives there may be higher than measured.
- **The model ages.** Phishing changes; it should be retrained on a recent feed every few months.

## Install the extension

1. Download or clone this repo.
2. Open `chrome://extensions`, turn on **Developer mode**, click **Load unpacked**, pick `extension/`.

## Reproduce

```bash
pip install -r requirements.txt
git clone https://github.com/openphish/public_feed data/raw/openphish-repo
python scripts/export_openphish.py data/raw/openphish-repo data/raw/openphish_history.csv
python scripts/fetch_curated_links.py data/raw/curated_links.csv
curl -L -o data/raw/crux-current.csv.gz https://raw.githubusercontent.com/zakird/crux-top-lists/main/data/global/current.csv.gz
PYTHONPATH=. python scripts/build_dataset.py
PYTHONPATH=. python scripts/train.py          # ~7 min on 2 cores; writes reports/ and extension/model.*
PYTHONPATH=. python scripts/allowlist.py
PYTHONPATH=. pytest -q && node --test tests/*.mjs
```
