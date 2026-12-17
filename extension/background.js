// Loads the model once and answers "is this URL phishy?" for content scripts
// and the popup. One copy of the 256 KB weight table instead of one per tab.
import { createModel } from "./model.js";

const ready = (async () => {
  const [meta, weights, allowlist] = await Promise.all([
    fetch(chrome.runtime.getURL("model.json")).then((r) => r.json()),
    fetch(chrome.runtime.getURL("model.bin")).then((r) => r.arrayBuffer()).then((b) => new Int8Array(b)),
    fetch(chrome.runtime.getURL("allowlist.json")).then((r) => r.json()),
  ]);
  return createModel(meta, weights, allowlist);
})();

chrome.runtime.onMessage.addListener((msg, sender, reply) => {
  if (msg?.type !== "check") return false;
  ready.then((model) => {
    const results = msg.urls.map((u) => model.check(u));
    // Badge on the tab when the page itself looks like phishing.
    if (msg.page && sender.tab?.id !== undefined) {
      const page = results[0];
      chrome.action.setBadgeText({ tabId: sender.tab.id, text: page.phishy ? "!" : "" });
      chrome.action.setBadgeBackgroundColor({ tabId: sender.tab.id, color: "#d93a75" });
    }
    reply(results);
  });
  return true; // reply asynchronously
});
