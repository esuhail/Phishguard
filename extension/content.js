// Marks risky links on the page and asks before opening one.
// Content scripts can't be ES modules, so scoring happens in the background worker.
(() => {
  const checked = new WeakMap(); // <a> -> result
  const check = (urls, page = false) => chrome.runtime.sendMessage({ type: "check", urls, page });

  // The page itself.
  check([location.href], true).then(([r]) => { if (r.phishy) banner(r); });

  async function scan() {
    const links = [...document.querySelectorAll("a[href^='http']")].filter((a) => !checked.has(a));
    if (!links.length) return;
    // Batches keep each message small on link-heavy pages.
    for (let i = 0; i < links.length; i += 200) {
      const batch = links.slice(i, i + 200);
      const results = await check(batch.map((a) => a.href));
      batch.forEach((a, j) => {
        checked.set(a, results[j]);
        if (results[j].phishy) a.classList.add("phishguard-risky");
      });
    }
  }

  document.addEventListener("click", (e) => {
    const a = e.target instanceof Element ? e.target.closest("a.phishguard-risky") : null;
    if (!a || a.dataset.phishguardOk) return;
    e.preventDefault();
    e.stopImmediatePropagation();
    confirmOpen(a);
  }, true);

  function confirmOpen(a) {
    const host = new URL(a.href).hostname;
    const box = el("div", "phishguard-sheet", [
      el("div", "phishguard-card", [
        el("h2", "", ["This link looks like phishing"]),
        el("p", "", ["It goes to ", el("b", "", [host]), ". Pages like this often copy a real login page to steal passwords."]),
        el("div", "phishguard-actions", [
          button("Stay here", "phishguard-safe", () => box.remove()),
          button("Open anyway", "phishguard-risk", () => { box.remove(); a.dataset.phishguardOk = "1"; a.click(); }),
        ]),
      ]),
    ]);
    box.addEventListener("click", (e) => { if (e.target === box) box.remove(); });
    document.documentElement.append(box);
    box.querySelector(".phishguard-safe").focus();
  }

  function banner(r) {
    const b = el("div", "phishguard-banner", [
      el("b", "", ["PhishGuard: "]),
      "this page's address looks like phishing. Don't enter passwords or payment details here.",
      button("Dismiss", "phishguard-dismiss", () => b.remove()),
    ]);
    b.setAttribute("role", "alert");
    document.documentElement.append(b);
  }

  function el(tag, cls, kids) {
    const n = document.createElement(tag);
    if (cls) n.className = cls;
    n.append(...kids);
    return n;
  }
  function button(text, cls, onClick) {
    const b = el("button", cls, [text]);
    b.type = "button";
    b.addEventListener("click", onClick);
    return b;
  }

  scan();
  // Pages that load links later (feeds, webmail) get re-scanned, at most twice a second.
  let pending = false;
  new MutationObserver(() => {
    if (pending) return;
    pending = true;
    setTimeout(() => { pending = false; scan(); }, 500);
  }).observe(document.documentElement, { childList: true, subtree: true });
})();
