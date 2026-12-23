const API_URL = "http://127.0.0.1:8000/check-url";
const allowList = new Set();
const checkedCache = new Map();

chrome.webNavigation.onBeforeNavigate.addListener(async (details) => {
  if (details.frameId !== 0) return;

  const url = details.url;
  if (!url.startsWith("http://") && !url.startsWith("https://")) return;

  const blockedPagePrefix = chrome.runtime.getURL("blocked.html");
  if (url.startsWith(blockedPagePrefix)) return;

  const parsed = new URL(url);
  if (parsed.hostname === "127.0.0.1" || parsed.hostname === "localhost") return;
  if (allowList.has(url)) return;

  const { enabled = true } = await chrome.storage.local.get({ enabled: true });
  if (!enabled) return;

  try {
    let data = checkedCache.get(url);
    if (!data) {
      const res = await fetch(API_URL, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ url })
      });
      if (!res.ok) return;
      data = await res.json();
      checkedCache.set(url, data);
    }

    if (data.blocked) {
      const params = new URLSearchParams({
        url,
        layer: data.layer_used || "",
        score: String(data.score ?? ""),
        nb_prob: data.nb_prob !== undefined && data.nb_prob !== null ? String(data.nb_prob) : "",
        url_score: data.url_score !== undefined && data.url_score !== null ? String(data.url_score) : "",
        reason: data.reason || "Tautan terdeteksi berisiko."
      });
      chrome.tabs.update(details.tabId, {
        url: `${blockedPagePrefix}?${params.toString()}`
      });
    }
  } catch (err) {
    console.warn("Phishing Guard API unreachable:", err);
  }
});

chrome.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
  if (msg.type === "ALLOW_ONCE" && msg.url) {
    allowList.add(msg.url);
    sendResponse({ ok: true });
  }
});
