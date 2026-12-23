const EMAIL_HASH_LIMIT = 400;
let lastCheckedKey = "";

function extractGmailPayload() {
  if (!location.hostname.includes("mail.google.com")) return null;

  const bodies = Array.from(document.querySelectorAll("div.a3s.aiL, div.ii.gt div.a3s"));
  const bodyEl = bodies.reverse().find((el) => (el.innerText || "").trim().length >= 20);
  if (!bodyEl) return null;

  const subjectEl = document.querySelector("h2.hP");
  const senderEl = document.querySelector("span.gD[email], [data-hovercard-id]");
  const subject = (subjectEl?.innerText || document.title || "").trim();
  const sender = (senderEl?.getAttribute("email") || senderEl?.innerText || "").trim();
  const body = (bodyEl.innerText || "").trim();

  const msgContainer = bodyEl.closest("[data-message-id]") || bodyEl.parentElement;
  const msgId = msgContainer?.getAttribute("data-message-id") || "";
  const overlayHost = bodyEl.parentElement || msgContainer;

  return { msgId, subject, sender, body, overlayHost };
}

function renderEmailReport(host, data, payload) {
  if (!host) return;
  const existing = host.querySelector("#phishing-guard-panel");
  if (existing) existing.remove();

  const isBlocked = Boolean(data.blocked);
  const panel = document.createElement("div");
  panel.id = "phishing-guard-panel";
  panel.style.cssText = [
    `border:2px solid ${isBlocked ? "#dc2626" : "#d97706"}`,
    `background:${isBlocked ? "#fef2f2" : "#fffbeb"}`,
    `color:${isBlocked ? "#7f1d1d" : "#78350f"}`,
    "padding:14px 16px",
    "border-radius:10px",
    "margin:10px 0 14px 0",
    "font-family:system-ui,-apple-system,sans-serif",
    "font-size:13px",
    "line-height:1.45",
  ].join(";");

  const nbPct = data.nb_prob != null ? `${(Number(data.nb_prob) * 100).toFixed(2)}%` : "-";
  const llmText = data.llm_reason
    ? `${data.llm_verdict || "-"} (conf: ${data.llm_confidence ?? "-"}) — ${data.llm_reason}`
    : "Belum dipanggil (di luar area abu-abu)";

  panel.innerHTML = `
    <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap;">
      <strong>${isBlocked ? "DIBLOKIR" : "TERPANTAU"} — ${data.layer_used || "2-Layer Guard"}</strong>
      <span style="font-size:12px;opacity:0.9;">NB: ${nbPct}</span>
    </div>
    <div style="margin-top:6px;"><strong>Alasan:</strong> ${escapeHtml(data.reason || "-")}</div>
    <div style="margin-top:4px;"><strong>Analisis LLM:</strong> ${escapeHtml(llmText)}</div>
    <div style="margin-top:10px;display:flex;gap:8px;flex-wrap:wrap;">
      <button id="pg-force-llm" style="padding:5px 10px;cursor:pointer;">Analisis Ulang dengan LLM</button>
      ${isBlocked ? '<button id="pg-dismiss" style="padding:5px 10px;cursor:pointer;">Tampilkan Isi Email</button>' : ""}
    </div>
  `;

  host.prepend(panel);

  panel.querySelector("#pg-force-llm")?.addEventListener("click", () => {
    runEmailCheck(payload, true);
  });
  panel.querySelector("#pg-dismiss")?.addEventListener("click", () => {
    panel.remove();
  });
}

function escapeHtml(str) {
  return String(str)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

async function runEmailCheck(payload, forceLlm = false) {
  try {
    const res = await fetch("http://127.0.0.1:8000/check-email", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        subject: payload.subject,
        sender: payload.sender,
        body: payload.body.slice(0, 4000),
        force_llm: forceLlm,
      }),
    });
    if (!res.ok) return;
    const data = await res.json();
    renderEmailReport(payload.overlayHost, data, payload);
  } catch (err) {
    console.warn("Phishing Guard Gmail check error:", err);
  }
}

function scanGmail() {
  const payload = extractGmailPayload();
  if (!payload) return;
  const key = `${payload.msgId}|${payload.subject}|${payload.body.slice(0, EMAIL_HASH_LIMIT)}`;
  if (key === lastCheckedKey) return;
  lastCheckedKey = key;
  runEmailCheck(payload, false);
}

const gmailObserver = new MutationObserver(() => scanGmail());
if (document.body) {
  gmailObserver.observe(document.body, { childList: true, subtree: true });
}
window.addEventListener("hashchange", () => {
  lastCheckedKey = "";
  setTimeout(scanGmail, 600);
});
setTimeout(scanGmail, 800);
