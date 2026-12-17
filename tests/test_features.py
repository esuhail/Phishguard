import json
from pathlib import Path

import numpy as np
import pytest

from phishguard.features import DIM, indices, tokens
from scripts.allowlist import allowed

ROOT = Path(__file__).resolve().parent.parent


def test_tokens_cover_host_path_and_structure():
    t = tokens("https://secure-login.example.pages.dev/signin?id=1")
    assert "h:^se" in t and "p:/si" in t
    assert {"s:https", "t:dev", "hy:1"} <= set(t)


def test_structural_flags():
    assert "f:ip" in tokens("http://203.0.113.7/x")
    assert "f:userinfo" in tokens("https://paypal.com@evil.example")
    assert "f:punycode" in tokens("https://аpple.com")
    assert "f:port" in tokens("http://example.com:8080")


def test_indices_are_stable_sorted_and_in_range():
    a = indices("https://example.com/a")
    assert a == indices("https://EXAMPLE.com/a/".rstrip("/")) == sorted(set(a))
    assert all(0 <= i < DIM for i in a)


def test_allowlist_matches_site_and_subdomains_only():
    sites = {"whatsapp.com", "evil.pages.dev"}
    assert allowed("web.whatsapp.com", sites)
    assert allowed("whatsapp.com", sites)
    assert not allowed("whatsapp.com.login-verify.net", sites)
    assert not allowed("other.pages.dev", sites)


@pytest.mark.skipif(not (ROOT / "extension/model.bin").exists(), reason="model not trained")
def test_exported_model_flags_obvious_phishing_and_passes_obvious_benign():
    meta = json.loads((ROOT / "extension/model.json").read_text())
    q = np.frombuffer((ROOT / "extension/model.bin").read_bytes(), dtype=np.int8).astype(float)
    score = lambda u: q[indices(u)].sum() * meta["scale"] + meta["bias"]
    assert q.size == meta["dim"] == DIM
    assert score("http://paypal-account-verify.secure-login.xyz/signin/update") >= meta["threshold"]
    assert score("https://docs.python.org/3/library/urllib.parse.html") < meta["threshold"]
