// The extension must score URLs exactly like the Python model that was evaluated.
// tests/vectors.json is written by scripts/train.py; run with: node --test tests/
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { canonical, createModel, indices, murmur3 } from "../extension/model.js";

const meta = JSON.parse(readFileSync(new URL("../extension/model.json", import.meta.url)));
const weights = new Int8Array(readFileSync(new URL("../extension/model.bin", import.meta.url)));
const vectors = JSON.parse(readFileSync(new URL("./vectors.json", import.meta.url)));

test("murmur3 matches sklearn's murmurhash3_32", () => {
  // Known values from sklearn.utils.murmurhash3_32(s, seed=0, positive=True).
  assert.equal(murmur3(""), 0);
  assert.equal(murmur3("a"), 1009084850);
  assert.equal(murmur3("hello"), 613153351);
});

test("canonical form", () => {
  assert.equal(canonical("HTTPS://WWW.Example.COM:443/"), "https://www.example.com");
  assert.equal(canonical("example.com/a?b=1#frag"), "http://example.com/a?b=1");
  assert.equal(canonical("https://user:pw@host.com:8080/x"), "https://user@host.com:8080/x");
  assert.equal(canonical("https://x.com/?q=1"), "https://x.com?q=1");
});

test("same bucket indices and scores as Python on every vector", () => {
  const model = createModel(meta, weights);
  for (const v of vectors) {
    assert.deepEqual(indices(v.url, meta.dim), v.indices, v.url);
    assert.ok(Math.abs(model.score(v.url) - v.score) < 1e-6, v.url);
  }
});
