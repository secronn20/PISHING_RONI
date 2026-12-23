const params = new URLSearchParams(location.search);
const targetUrl = params.get("url") || "";

document.getElementById("target-url").textContent = targetUrl;
document.getElementById("layer").textContent = params.get("layer") || "-";
document.getElementById("score").textContent = params.get("score") || "-";
document.getElementById("reason").textContent = params.get("reason") || "";

document.getElementById("back-btn").addEventListener("click", () => {
  if (history.length > 1) history.back();
  else window.close();
});

document.getElementById("proceed-btn").addEventListener("click", () => {
  chrome.runtime.sendMessage({ type: "ALLOW_ONCE", url: targetUrl }, () => {
    if (targetUrl) location.replace(targetUrl);
  });
});
