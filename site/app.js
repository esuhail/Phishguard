// Demo page: the same model and code the Chrome extension uses, run in the page.
import { canonical, createModel, murmur3, tokens } from "./model.js";

const EXAMPLES = {
  caught: [
    "https://blue-leaf-5cd6.hgthpisoa-0f6.workers.dev/meta.help",
    "https://shopee-939.blogspot.com?m=1",
    "https://aramex.mattor.cyou/ae",
    "http://farquro-mpt-zelvani-c2x6me85.pages.dev",
    "https://php-web-server--creditolafise.replit.app",
  ],
  missed: [
    "https://cnfrmaccs-home0log.github.io",
    "https://nezoweka.ddnss.org/zozib/",
    "https://mobashop.gamerstored.com",
  ],
  safe: [
    "https://docs.python.org/3/library/urllib.parse.html",
    "https://rfortherestofus.com/2024/06/parameterized-reporting-quarto",
    "https://calculusmadeeasy.org",
    "https://web.whatsapp.com",
  ],
};

const [meta, weights, allowlist] = await Promise.all([
  fetch("model.json").then((r) => r.json()),
  fetch("model.bin").then((r) => r.arrayBuffer()).then((b) => new Int8Array(b)),
  fetch("allowlist.json").then((r) => r.json()),
]);
const model = createModel(meta, weights, allowlist);
const $ = (id) => document.getElementById(id);

/** Each distinct bucket's contribution, labelled with the token(s) that hit it. */
function reasons(url) {
  const byBucket = new Map();
  for (const t of tokens(url)) {
    const i = murmur3(t) % meta.dim;
    if (!byBucket.has(i)) byBucket.set(i, t);
  }
  return [...byBucket].map(([i, t]) => ({ token: t, w: weights[i] * meta.scale }))
    .sort((a, b) => Math.abs(b.w) - Math.abs(a.w)).slice(0, 8);
}

// Human wording for each token type. Buckets use the same edges as features.py.
const RANGES = {
  "nl:": ["1 part", "2 parts", "3 parts", "4 parts", "5-6 parts", "7+ parts"],
  "hl:": ["under 10", "10-15", "16-23", "24-31", "32-47", "48+"],
  "pl:": ["none", "under 10", "10-29", "30-59", "60-119", "120+"],
  "hd:": ["no", "1-2", "3-5", "6+"],
  "hy:": ["no", "1", "2-3", "4+"],
};
const FLAGS = { ip: "host is an IP address", userinfo: "has user@ before the host", punycode: "punycode (look-alike letters) in host", port: "unusual port" };

function describe(t) {
  const [kind, value] = [t.slice(0, t.indexOf(":") + 1), t.slice(t.indexOf(":") + 1)];
  if (kind === "h:") {
    if (value.startsWith("^")) return `host starts with “${value.slice(1)}”`;
    if (value.endsWith("$")) return `host ends with “${value.slice(0, -1)}”`;
    return `“${value}” in host`;
  }
  if (kind === "p:") return `“${value}” in path`;
  if (kind === "s:") return `${value} link`;
  if (kind === "t:") return `.${value} domain`;
  if (kind === "f:") return FLAGS[value];
  const r = RANGES[kind][Number(value)];
  return {
    "nl:": `host has ${r}`, "hl:": `host is ${r} characters`, "pl:": `path length: ${r} characters`,
    "hd:": `${r} digits in host`, "hy:": `${r} hyphens in host`,
  }[kind];
}

const pct = (p) => (p > 0.99 ? "over 99%" : p < 0.01 ? "under 1%" : `${(p * 100).toFixed(0)}%`);

function show(raw) {
  const url = raw.trim();
  if (!url) return;
  const r = model.check(url);
  const box = $("result");
  box.hidden = false;
  box.className = `card result ${r.phishy ? "is-bad" : "is-good"}`;
  $("canon").textContent = canonical(url);
  if (r.reason === "known site") {
    $("verdict").textContent = "Known site: no warning";
    $("bar").style.width = "0%";
    $("mark").style.left = "0%";
    $("score").textContent = "This site is one of the ~800 most-visited sites, which are checked before the model.";
    $("why-wrap").hidden = true;
    return;
  }
  const p = r.probability;
  const t = 1 / (1 + Math.exp(-meta.threshold));
  $("verdict").textContent = r.phishy ? "Looks like phishing" : "No phishing signs in the address";
  $("bar").style.width = `${(p * 100).toFixed(1)}%`;
  $("mark").style.left = `${(t * 100).toFixed(1)}%`;
  $("score").textContent = `Risk ${pct(p)}. The extension warns above ${(t * 100).toFixed(0)}% (the line on the bar).`;
  $("why-wrap").hidden = false;
  $("why").replaceChildren(...reasons(url).map(({ token, w }) => {
    const li = document.createElement("li");
    li.className = w > 0 ? "up" : "down";
    const c = Object.assign(document.createElement("code"), { textContent: describe(token) });
    const s = Object.assign(document.createElement("span"), { className: "w", textContent: (w > 0 ? "+" : "") + w.toFixed(2) });
    li.append(c, s);
    return li;
  }));
}

for (const [group, urls] of Object.entries(EXAMPLES)) {
  $(`ex-${group}`).replaceChildren(...urls.map((u) => {
    const li = document.createElement("li");
    const b = Object.assign(document.createElement("button"), { type: "button", className: "ex", textContent: u });
    b.addEventListener("click", () => { $("url").value = u; show(u); $("result").scrollIntoView({ behavior: "smooth", block: "nearest" }); });
    li.append(b);
    return li;
  }));
}

$("form").addEventListener("submit", (e) => { e.preventDefault(); show($("url").value); });
const q = new URLSearchParams(location.search).get("url");
if (q) { $("url").value = q; show(q); }
