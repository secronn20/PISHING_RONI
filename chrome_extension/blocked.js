const params = new URLSearchParams(location.search);
const targetUrl = params.get("url") || "";
const layer = params.get("layer") || "-";
const score = params.get("score") || "-";
const reason = params.get("reason") || "";
const nbProb = params.get("nb_prob");
const urlScore = params.get("url_score");
const llmVerdict = params.get("llm_verdict");
const llmConf = params.get("llm_confidence");
const llmReason = params.get("llm_reason");
const reasonsRaw = params.get("reasons") || "";

document.getElementById("target-url").textContent = targetUrl;
document.getElementById("layer").textContent = layer;
document.getElementById("score").textContent = score;
document.getElementById("reason").textContent = reason || "Tidak ada ringkasan tambahan.";

const nbNum = Number(nbProb);
document.getElementById("nb-prob").textContent =
  nbProb !== null && nbProb !== "" && !Number.isNaN(nbNum)
    ? `${(nbNum * 100).toFixed(2)}% (${nbNum.toFixed(4)})`
    : "Tidak dikirim API";

document.getElementById("url-score").textContent =
  urlScore !== null && urlScore !== "" ? urlScore : "Tidak dikirim API";

document.getElementById("nb-summary").textContent =
  !Number.isNaN(nbNum)
    ? nbNum >= 0.65
      ? "Sinyal teks/TF-IDF condong ke phishing."
      : nbNum <= 0.35
      ? "Sinyal teks/TF-IDF condong aman, namun terangkat oleh fitur URL/LLM."
      : "Sinyal teks/TF-IDF berada di area abu-abu."
    : "Tambahkan field nb_prob & url_score pada respons /check-url agar rincian penuh.";

document.getElementById("llm-verdict").textContent = llmVerdict || (layer.includes("LLM") ? layer : "Tidak dipanggil");
document.getElementById("llm-conf").textContent = llmConf || "-";
document.getElementById("llm-reason").textContent =
  llmReason || (layer.includes("LLM") ? reason : "Keputusan diambil tanpa pemanggilan LLM.");

const listEl = document.getElementById("reasons-list");
const items = reasonsRaw
  .split("|")
  .map((s) => s.trim())
  .filter(Boolean);
if (items.length === 0 && reason) items.push(reason);
for (const item of items) {
  const li = document.createElement("li");
  li.textContent = item;
  listEl.appendChild(li);
}

document.getElementById("back-btn").addEventListener("click", () => {
  if (history.length > 1) history.back();
  else window.close();
});

document.getElementById("proceed-btn").addEventListener("click", () => {
  chrome.runtime.sendMessage({ type: "ALLOW_ONCE", url: targetUrl }, () => {
    if (targetUrl) location.replace(targetUrl);
  });
});
