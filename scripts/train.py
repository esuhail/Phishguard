"""Train, evaluate and export the models.

Three models, one honest evaluation:
- baseline:   logistic regression on 20 hand-made features
- lightgbm:   gradient-boosted trees on the same 20 features
- hashed:     logistic regression on hashed character n-grams (what ships)

The operating threshold is picked on the validation split so that 1% of
benign validation URLs would be flagged, then frozen and applied to test. We
also re-train the shipped model on a random split to show how much a leaky
split inflates the numbers.

Usage: PYTHONPATH=. python scripts/train.py
"""
from __future__ import annotations

import json
import time
from multiprocessing import Pool
from pathlib import Path

import lightgbm as lgb
import numpy as np
import pandas as pd
import scipy.sparse as sp
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import average_precision_score, roc_auc_score
from sklearn.model_selection import train_test_split
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler

from phishguard import handcrafted
from phishguard.features import DIM, NGRAMS, indices

DATA = Path("data/processed")
REPORTS = Path("reports")
EXT = Path("extension")
TARGET_FPR = 0.01


def hashed_matrix(urls: list[str]) -> sp.csr_matrix:
    with Pool() as pool:
        rows = pool.map(indices, urls, chunksize=2000)
    indptr = np.cumsum([0] + [len(r) for r in rows])
    cols = np.fromiter((c for r in rows for c in r), dtype=np.int32, count=indptr[-1])
    return sp.csr_matrix((np.ones(len(cols), dtype=np.float32), cols, indptr), shape=(len(urls), DIM))


def hand_matrix(urls: list[str]) -> np.ndarray:
    with Pool() as pool:
        return np.array(pool.map(handcrafted.row, urls, chunksize=2000), dtype=np.float32)


def threshold_at_fpr(y: np.ndarray, s: np.ndarray, fpr: float) -> float:
    return float(np.quantile(s[y == 0], 1 - fpr))


def report(name: str, y: np.ndarray, s: np.ndarray, thr: float, mask_new: np.ndarray, pop_s: np.ndarray) -> dict:
    flagged = s >= thr
    return {
        "model": name,
        "roc_auc": round(roc_auc_score(y, s), 4),
        "pr_auc": round(average_precision_score(y, s), 4),
        "recall": round(flagged[y == 1].mean(), 4),
        "recall_new_hosts": round(flagged[(y == 1) & mask_new].mean(), 4),
        "fpr": round(flagged[y == 0].mean(), 4),
        "fpr_top10k_sites": round((pop_s >= thr).mean(), 4),
    }


def write_vectors(te: pd.DataFrame, q: np.ndarray, scale: float, bias: float) -> None:
    """Parity vectors: the JS implementation must produce these indices and scores."""
    sample = pd.concat([te[te.label == 1].sample(25, random_state=1), te[te.label == 0].sample(25, random_state=1)]).url
    sample = list(sample) + ["https://PayPal.com@203.0.113.7:8080/login", "xn--pple-43d.com/verify?id=1",
                             "WWW.Example.com/", "https://аpple.com/login", "https://x.com/?q=1#top"]
    vec = []
    for u in sample:
        idx = indices(u)
        # int() before summing: numpy int8 sums wrap around at 127.
        vec.append({"url": u, "indices": idx, "score": sum(int(q[i]) for i in idx) * scale + bias})
    Path("tests/vectors.json").write_text(json.dumps(vec, indent=1, ensure_ascii=False))


def main() -> None:
    t0 = time.time()
    tr, va, te = (pd.read_csv(DATA / f"{n}.csv.gz") for n in ("train", "val", "test"))
    pop = pd.read_csv(DATA / "popular_top10k.csv.gz")
    y_tr, y_va, y_te = (d.label.to_numpy() for d in (tr, va, te))
    new_te = te.new_host.to_numpy(dtype=bool)
    print("featurising", flush=True)
    H = {k: hashed_matrix(d.url.tolist()) for k, d in (("tr", tr), ("va", va), ("te", te), ("pop", pop))}
    F = {k: hand_matrix(d.url.tolist()) for k, d in (("tr", tr), ("va", va), ("te", te), ("pop", pop))}
    print(f"features ready in {time.time() - t0:.0f}s", flush=True)

    results, models = [], {}

    base = make_pipeline(StandardScaler(), LogisticRegression(max_iter=2000))
    base.fit(F["tr"], y_tr)
    sc = lambda X: base.predict_proba(X)[:, 1]
    thr = threshold_at_fpr(y_va, sc(F["va"]), TARGET_FPR)
    results.append(report("baseline (logreg, 20 hand features)", y_te, sc(F["te"]), thr, new_te, sc(F["pop"])))

    gbm = lgb.LGBMClassifier(n_estimators=2000, learning_rate=0.05, num_leaves=63, verbose=-1)
    gbm.fit(F["tr"], y_tr, eval_X=F["va"], eval_y=y_va, callbacks=[lgb.early_stopping(50, verbose=False)])
    sg = lambda X: gbm.predict_proba(X)[:, 1]
    thr = threshold_at_fpr(y_va, sg(F["va"]), TARGET_FPR)
    results.append(report("lightgbm (20 hand features)", y_te, sg(F["te"]), thr, new_te, sg(F["pop"])))

    best = None
    for C in (0.1, 0.3, 1.0):
        m = LogisticRegression(C=C, max_iter=300, solver="liblinear")
        m.fit(H["tr"], y_tr)
        auc = roc_auc_score(y_va, m.decision_function(H["va"]))
        print(f"hashed C={C} val auc={auc:.4f}", flush=True)
        if best is None or auc > best[0]:
            best = (auc, C, m)
    _, C, hashed = best

    # Quantise to int8 exactly as the extension stores it, and evaluate *that*.
    w = hashed.coef_[0].astype(np.float64)
    scale = float(np.abs(w).max() / 127)
    q = np.clip(np.round(w / scale), -127, 127).astype(np.int8)
    bias = float(hashed.intercept_[0])
    sq = lambda X: X @ (q.astype(np.float64) * scale) + bias
    thr = threshold_at_fpr(y_va, sq(H["va"]), TARGET_FPR)
    results.append(report(f"hashed n-grams (logreg C={C}, int8, ships)", y_te, sq(H["te"]), thr, new_te, sq(H["pop"])))
    shipped_thr = thr

    # The leaky comparison: same model, random split of the same URLs.
    allX = sp.vstack([H["tr"], H["va"], H["te"]]).tocsr()
    ally = np.concatenate([y_tr, y_va, y_te])
    Xa, Xb, ya, yb = train_test_split(allX, ally, test_size=0.2, random_state=7, stratify=ally)
    Xa, Xv, ya, yv = train_test_split(Xa, ya, test_size=0.15, random_state=7, stratify=ya)
    leaky = LogisticRegression(C=C, max_iter=300, solver="liblinear").fit(Xa, ya)
    thr_l = threshold_at_fpr(yv, leaky.decision_function(Xv), TARGET_FPR)
    sb = leaky.decision_function(Xb)
    results.append({"model": "hashed n-grams, RANDOM split (leaky, for comparison)",
                    "roc_auc": round(roc_auc_score(yb, sb), 4), "pr_auc": round(average_precision_score(yb, sb), 4),
                    "recall": round((sb[yb == 1] >= thr_l).mean(), 4), "recall_new_hosts": None,
                    "fpr": round((sb[yb == 0] >= thr_l).mean(), 4), "fpr_top10k_sites": None})

    REPORTS.mkdir(exist_ok=True)
    meta = {"train": len(tr), "val": len(va), "test": len(te), "test_phish": int(y_te.sum()),
            "test_phish_new_hosts": int((y_te.astype(bool) & new_te).sum()), "target_val_fpr": TARGET_FPR}
    (REPORTS / "metrics.json").write_text(json.dumps({"data": meta, "results": results}, indent=2))
    print(pd.DataFrame(results).to_string(index=False))

    # ---- export the shipped model for the extension ----
    EXT.mkdir(exist_ok=True)
    (EXT / "model.bin").write_bytes(q.tobytes())
    (EXT / "model.json").write_text(json.dumps({
        "dim": DIM, "ngrams": list(NGRAMS), "scale": scale, "bias": bias, "threshold": shipped_thr,
        "trained_on": "OpenPhish feed history before 2026-06-01 + curated links + CrUX origins",
    }, indent=2))
    write_vectors(te, q, scale, bias)
    print(f"done in {time.time() - t0:.0f}s; threshold {shipped_thr:.3f}")


if __name__ == "__main__":
    main()
