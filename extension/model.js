// PhishGuard model, in the browser.
//
// A line-for-line port of phishguard/urls.py `canonical` and
// phishguard/features.py `tokens`/`indices`. Any change there must be made here
// too; tests/test_parity.mjs checks both produce the same bucket indices and
// scores on tests/vectors.json, which the Python trainer writes.
//
// Everything runs locally: no URL ever leaves the browser, and there is no
// server to rate-limit or pay for.

const NGRAMS = [3, 4, 5];
const IP = /^\d{1,3}(\.\d{1,3}){3}$/;
const encoder = new TextEncoder();

/** MurmurHash3 x86 32-bit, seed 0, over UTF-8 bytes (same as sklearn's murmurhash3_32). */
export function murmur3(str, seed = 0) {
  const bytes = encoder.encode(str);
  const n = bytes.length;
  const c1 = 0xcc9e2d51;
  const c2 = 0x1b873593;
  let h = seed >>> 0;
  let i = 0;
  for (const end = n & ~3; i < end; i += 4) {
    let k = bytes[i] | (bytes[i + 1] << 8) | (bytes[i + 2] << 16) | (bytes[i + 3] << 24);
    k = Math.imul(k, c1);
    k = (k << 15) | (k >>> 17);
    k = Math.imul(k, c2);
    h ^= k;
    h = (h << 13) | (h >>> 19);
    h = (Math.imul(h, 5) + 0xe6546b64) | 0;
  }
  let k = 0;
  switch (n & 3) {
    case 3: k ^= bytes[i + 2] << 16; // falls through
    case 2: k ^= bytes[i + 1] << 8; // falls through
    case 1:
      k ^= bytes[i];
      k = Math.imul(k, c1);
      k = (k << 15) | (k >>> 17);
      k = Math.imul(k, c2);
      h ^= k;
  }
  h ^= n;
  h ^= h >>> 16;
  h = Math.imul(h, 0x85ebca6b);
  h ^= h >>> 13;
  h = Math.imul(h, 0xc2b2ae35);
  h ^= h >>> 16;
  return h >>> 0;
}

/** Python's urllib.parse.urlsplit, reduced to the parts we use. */
function split(url) {
  const i = url.indexOf("://");
  const scheme = url.slice(0, i).toLowerCase();
  let rest = url.slice(i + 3);
  const hash = rest.indexOf("#");
  if (hash >= 0) rest = rest.slice(0, hash);
  const end = rest.search(/[/?]/);
  const netloc = end < 0 ? rest : rest.slice(0, end);
  const after = end < 0 ? "" : rest.slice(end);
  const q = after.indexOf("?");
  const path = q < 0 ? after : after.slice(0, q);
  const query = q < 0 ? "" : after.slice(q + 1);
  const at = netloc.lastIndexOf("@");
  const userinfo = at >= 0 ? netloc.slice(0, at) : null;
  const hostport = at >= 0 ? netloc.slice(at + 1) : netloc;
  let hostname = hostport;
  let port = null;
  const colon = hostport.indexOf(":");
  if (colon >= 0) {
    hostname = hostport.slice(0, colon);
    const p = hostport.slice(colon + 1);
    if (/^\d+$/.test(p)) port = parseInt(p, 10);
  }
  return {
    scheme, netloc, path, query,
    username: userinfo === null ? null : userinfo.split(":")[0],
    hostname: hostname.toLowerCase(),
    port,
  };
}

/** Same rules as phishguard.urls.canonical. */
export function canonical(raw) {
  let url = raw.replace(/[\t\r\n]/g, "").trim();
  if (!url.includes("://")) url = "http://" + url;
  const p = split(url);
  let host = p.hostname.replace(/\.+$/, "");
  // Browsers already give punycode; convert anything else the same way Python does.
  if (/[^\x00-\x7f]/.test(host)) {
    try { host = new URL("http://" + host).hostname; } catch { /* keep as is */ }
  }
  let netloc = host;
  if (p.username) netloc = `${p.username}@${netloc}`;
  if (p.port && !((p.scheme === "http" && p.port === 80) || (p.scheme === "https" && p.port === 443))) {
    netloc = `${netloc}:${p.port}`;
  }
  const path = p.path === "" || p.path === "/" ? "" : p.path;
  let out = `${p.scheme}://${netloc}${path && !path.startsWith("/") ? "/" : ""}${path}`;
  if (p.query) out += "?" + p.query;
  return out;
}

const bucket = (n, edges) => {
  const i = edges.findIndex((e) => n < e);
  return i < 0 ? edges.length : i;
};

/** Same tokens, in the same order, as phishguard.features.tokens. */
export function tokens(url) {
  const u = canonical(url).toLowerCase();
  const p = split(u);
  const host = p.hostname;
  const rest = u.slice(p.scheme.length + 3 + p.netloc.length);
  const out = [];
  for (const [prefix, text] of [["h:", `^${host}$`], ["p:", rest]]) {
    const chars = Array.from(text); // code points, like Python string slicing
    for (const n of NGRAMS) {
      for (let i = 0; i + n <= chars.length; i++) out.push(prefix + chars.slice(i, i + n).join(""));
    }
  }
  const labels = host.split(".");
  const digits = [...host].filter((c) => c >= "0" && c <= "9").length;
  out.push(
    "s:" + p.scheme,
    "t:" + labels[labels.length - 1],
    "nl:" + bucket(labels.length, [2, 3, 4, 5, 7]),
    "hl:" + bucket(host.length, [10, 16, 24, 32, 48]),
    "pl:" + bucket(Array.from(rest).length, [1, 10, 30, 60, 120]),
    "hd:" + bucket(digits, [1, 3, 6]),
    "hy:" + bucket(host.split("-").length - 1, [1, 2, 4]),
  );
  if (IP.test(host)) out.push("f:ip");
  if (p.netloc.includes("@")) out.push("f:userinfo");
  if (host.includes("xn--")) out.push("f:punycode");
  if (p.port) out.push("f:port");
  return out;
}

export function indices(url, dim) {
  return [...new Set(tokens(url).map((t) => murmur3(t) % dim))].sort((a, b) => a - b);
}

/** True if host is an allowlisted site or a subdomain of one. */
export function allowed(host, sites) {
  const parts = host.split(".");
  for (let i = 0; i < parts.length - 1; i++) if (sites.has(parts.slice(i).join("."))) return true;
  return false;
}

/**
 * Build a scorer from the exported model.
 * @param {{dim:number, scale:number, bias:number, threshold:number}} meta  model.json
 * @param {Int8Array} weights  model.bin
 * @param {string[]} allowlist  allowlist.json
 */
export function createModel(meta, weights, allowlist = []) {
  const sites = new Set(allowlist);
  return {
    threshold: meta.threshold,
    score(url) {
      let s = 0;
      for (const i of indices(url, meta.dim)) s += weights[i];
      return s * meta.scale + meta.bias;
    },
    check(url) {
      let host = "";
      try { host = split(canonical(url).toLowerCase()).hostname; } catch { /* unparseable */ }
      if (host && allowed(host, sites)) return { url, score: null, phishy: false, reason: "known site" };
      const score = this.score(url);
      return { url, score, probability: 1 / (1 + Math.exp(-score)), phishy: score >= meta.threshold, reason: "model" };
    },
  };
}
