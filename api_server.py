import os
import re
from urllib.parse import urlparse
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from dotenv import load_dotenv
import joblib

from layer2_llm import analyze_with_llm

load_dotenv()

NB_MODEL_PATH = os.getenv("NB_MODEL_PATH", "models/nb_model.joblib")
VECTORIZER_PATH = os.getenv("VECTORIZER_PATH", "models/tfidf_vectorizer.joblib")
GRAY_ZONE_LOW = float(os.getenv("GRAY_ZONE_LOW", "0.35"))
GRAY_ZONE_HIGH = float(os.getenv("GRAY_ZONE_HIGH", "0.65"))

nb_model = joblib.load(NB_MODEL_PATH)
vectorizer = joblib.load(VECTORIZER_PATH)

app = FastAPI(title="2-Layer Phishing Guard API")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

class UrlCheckRequest(BaseModel):
    url: str
    title: str | None = ""
    referrer: str | None = ""
    email_text: str | None = ""

def extract_url_risk(url: str) -> tuple[float, list[str]]:
    reasons = []
    score = 0.0
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()
    full = url.lower()

    if parsed.scheme != "https":
        score += 0.20
        reasons.append("Tidak menggunakan HTTPS")
    if re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", host):
        score += 0.35
        reasons.append("Menggunakan alamat IP langsung")
    if "@" in full:
        score += 0.25
        reasons.append("Mengandung karakter '@' pada URL")
    if host.count("-") >= 3:
        score += 0.15
        reasons.append("Terlalu banyak tanda hubung pada domain")
    if any(k in full for k in ["login", "verify", "update", "suspend", "secure", "account", "signin"]):
        score += 0.20
        reasons.append("Mengandung kata kunci kredensial/verifikasi")
    if len(url) > 100:
        score += 0.10
        reasons.append("Panjang URL tidak wajar")
    return min(score, 0.95), reasons

@app.post("/check-url")
def check_url(req: UrlCheckRequest):
    url_score, reasons = extract_url_risk(req.url)
    synthetic_text = f"Link: {req.url} Title: {req.title or ''} Referrer: {req.referrer or ''}"
    vec = vectorizer.transform([synthetic_text])
    nb_prob = float(nb_model.predict_proba(vec)[0][1])
    combined_prob = round(0.65 * url_score + 0.35 * nb_prob, 4)

    if GRAY_ZONE_LOW <= combined_prob <= GRAY_ZONE_HIGH:
        llm_res = analyze_with_llm(
            f"URL: {req.url}\nJudul: {req.title}\nHeuristik: {', '.join(reasons) or 'tidak ada'}",
            combined_prob,
        )
        verdict = llm_res.get("verdict", "Safe Email")
        blocked = verdict.lower().startswith("phishing")
        return {
            "blocked": blocked,
            "layer_used": "Layer 2 (LLM)",
            "score": combined_prob,
            "nb_prob": round(nb_prob, 4),
            "url_score": round(url_score, 4),
            "verdict": verdict,
            "reason": llm_res.get("reason", "Terdeteksi mencurigakan oleh LLM."),
        }

    blocked = combined_prob > GRAY_ZONE_HIGH
    verdict = "Phishing Email" if blocked else "Safe Email"
    return {
        "blocked": blocked,
        "layer_used": "Layer 1 (URL + NB)",
        "score": combined_prob,
        "nb_prob": round(nb_prob, 4),
        "url_score": round(url_score, 4),
        "verdict": verdict,
        "reason": ", ".join(reasons) if reasons else "Skor risiko di luar area abu-abu.",
    }

class EmailCheckRequest(BaseModel):
    subject: str | None = ""
    sender: str | None = ""
    body: str
    force_llm: bool = False

@app.post("/check-email")
def check_email(req: EmailCheckRequest):
    text = f"Subject: {req.subject or ''}\nFrom: {req.sender or ''}\n{req.body}".strip()
    vec = vectorizer.transform([text])
    nb_prob = float(nb_model.predict_proba(vec)[0][1])

    if req.force_llm or (GRAY_ZONE_LOW <= nb_prob <= GRAY_ZONE_HIGH):
        llm_res = analyze_with_llm(text, nb_prob)
        llm_verdict = llm_res.get("verdict", "Safe Email")
        llm_conf = llm_res.get("confidence")
        llm_reason = llm_res.get("reason", "Terdeteksi mencurigakan oleh LLM.")
        in_gray = GRAY_ZONE_LOW <= nb_prob <= GRAY_ZONE_HIGH
        blocked = llm_verdict.lower().startswith("phishing") if in_gray else (nb_prob > GRAY_ZONE_HIGH)
        return {
            "blocked": blocked,
            "layer_used": "Layer 2 (LLM)" if in_gray else "Layer 1 + Layer 2 (Forced)",
            "nb_prob": round(nb_prob, 4),
            "llm_verdict": llm_verdict,
            "llm_confidence": llm_conf,
            "llm_reason": llm_reason,
            "verdict": llm_verdict if in_gray else ("Phishing Email" if blocked else "Safe Email"),
            "reason": llm_reason if in_gray else "Probabilitas Naive Bayes di luar area abu-abu.",
        }

    blocked = nb_prob > GRAY_ZONE_HIGH
    verdict = "Phishing Email" if blocked else "Safe Email"
    return {
        "blocked": blocked,
        "layer_used": "Layer 1 (Naive Bayes)",
        "nb_prob": round(nb_prob, 4),
        "llm_confidence": None,
        "verdict": verdict,
        "reason": "Probabilitas Naive Bayes di luar area abu-abu.",
    }