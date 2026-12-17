const check = (url) => chrome.runtime.sendMessage({ type: "check", urls: [url] }).then((r) => r[0]);

function show(node, r) {
  node.hidden = false;
  node.className = `verdict ${r.phishy ? "bad" : "ok"}`;
  const why = r.reason === "known site" ? "On the list of the most-visited sites."
    : `Risk score ${(r.probability * 100).toFixed(0)}%.`;
  node.replaceChildren(
    Object.assign(document.createElement("b"), { textContent: r.phishy ? "Looks like phishing" : "No phishing signs" }),
    Object.assign(document.createElement("span"), { textContent: why }),
    Object.assign(document.createElement("div"), { className: "host", textContent: r.url }),
  );
}

const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
const page = document.getElementById("page");
if (tab?.url?.startsWith("http")) show(page, await check(tab.url));
else page.textContent = "Open a web page to check it.";

const input = document.getElementById("u");
input.addEventListener("input", async () => {
  const v = input.value.trim();
  const out = document.getElementById("out");
  if (!v) { out.hidden = true; return; }
  show(out, await check(v));
});
