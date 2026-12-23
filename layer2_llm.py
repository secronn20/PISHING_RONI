import os
import json
import time
from dotenv import load_dotenv
from google import genai
from google.genai import errors

load_dotenv()


def _fallback_result(nb_prob: float, reason: str) -> dict:
    verdict = "Phishing Email" if nb_prob >= 0.5 else "Safe Email"
    return {
        "verdict": verdict,
        "confidence": 0.0,
        "reason": reason,
        "fallback": True,
    }


def analyze_with_llm(email_text: str, nb_prob: float) -> dict:
    """
    Menganalisis email yang masuk area abu-abu menggunakan Gemini API,
    dengan retry/backoff dan fallback model saat 503/429.
    """
    api_key = os.getenv("GEMINI_API_KEY")
    primary_model = os.getenv("GEMINI_MODEL", "gemini-2.5-flash")
    fallback_models_raw = os.getenv("GEMINI_FALLBACK_MODELS", "gemini-2.5-flash-lite")
    fallback_models = [m.strip() for m in fallback_models_raw.split(",") if m.strip()]

    models_to_try = []
    for m in [primary_model, *fallback_models]:
        if m not in models_to_try:
            models_to_try.append(m)

    if not api_key or "masukkan_api_key" in api_key:
        raise ValueError(
            "GEMINI_API_KEY belum diisi di file .env! "
            "Silakan isi API key Anda terlebih dahulu."
        )

    client = genai.Client(api_key=api_key)

    prompt = f"""Anda adalah analis keamanan siber spesialis deteksi email phishing.
Email berikut sebelumnya telah diperiksa oleh Layer 1 (Naive Bayes) dan mendapatkan
probabilitas phishing sebesar {nb_prob:.2f} (masuk kategori ragu-ragu / abu-abu).

Tugas Anda:
1. Tentukan apakah email ini "Phishing Email" atau "Safe Email".
2. Jelaskan alasan singkat (indikator social engineering, urgensi palsu, tautan/permintaan data sensitif, dll.).

Jawab dalam format JSON persis seperti berikut tanpa teks tambahan di luar JSON:
{{
  "verdict": "Phishing Email" atau "Safe Email",
  "confidence": 0.0 sampai 1.0,
  "reason": "penjelasan singkat dalam Bahasa Indonesia"
}}

Isi Email:
\"\"\"{email_text[:3000]}\"\"\"
"""

    last_err = None
    max_retries_per_model = 2

    for model_name in models_to_try:
        for attempt in range(max_retries_per_model + 1):
            try:
                response = client.models.generate_content(
                    model=model_name,
                    contents=prompt,
                )

                raw_text = (response.text or "").strip()
                if raw_text.startswith("```"):
                    raw_text = raw_text.strip("`").replace("json", "", 1).strip()

                try:
                    parsed = json.loads(raw_text)
                    if isinstance(parsed, dict):
                        return parsed
                except json.JSONDecodeError:
                    return {
                        "verdict": "Unknown",
                        "confidence": 0.0,
                        "reason": f"Respons LLM tidak berformat JSON: {raw_text}",
                    }
            except errors.APIError as e:
                last_err = e
                code = getattr(e, "code", None) or getattr(e, "status_code", None)
                if code in (429, 500, 502, 503, 504) and attempt < max_retries_per_model:
                    time.sleep(1.5 * (2 ** attempt))
                    continue
                break
            except Exception as e:
                last_err = e
                break

    return _fallback_result(
        nb_prob,
        f"Layer 2 LLM sedang sibuk/gagal ({type(last_err).__name__ if last_err else 'error'}); memakai fallback Layer 1.",
    )
