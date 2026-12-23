import os
import joblib
from dotenv import load_dotenv
from layer2_llm import analyze_with_llm

load_dotenv()

NB_MODEL_PATH = os.getenv("NB_MODEL_PATH", "models/nb_model.joblib")
VECTORIZER_PATH = os.getenv("VECTORIZER_PATH", "models/tfidf_vectorizer.joblib")
GRAY_ZONE_LOW = float(os.getenv("GRAY_ZONE_LOW", "0.35"))
GRAY_ZONE_HIGH = float(os.getenv("GRAY_ZONE_HIGH", "0.65"))

def predict_email(email_text: str) -> dict:
    model = joblib.load(NB_MODEL_PATH)
    vectorizer = joblib.load(VECTORIZER_PATH)

    vec = vectorizer.transform([email_text])
    phishing_prob = float(model.predict_proba(vec)[0][1])

    # Cek apakah masuk area abu-abu
    if GRAY_ZONE_LOW <= phishing_prob <= GRAY_ZONE_HIGH:
        print(f"[Layer 1] Probabilitas phishing = {phishing_prob:.2f} (Area abu-abu) -> Diteruskan ke Layer 2 (LLM)")
        llm_result = analyze_with_llm(email_text, phishing_prob)
        return {
            "layer_used": "Layer 2 (LLM)",
            "nb_phishing_prob": round(phishing_prob, 4),
            "final_verdict": llm_result.get("verdict"),
            "confidence": llm_result.get("confidence"),
            "reason": llm_result.get("reason"),
        }
    else:
        verdict = "Phishing Email" if phishing_prob > GRAY_ZONE_HIGH else "Safe Email"
        print(f"[Layer 1] Probabilitas phishing = {phishing_prob:.2f} -> Diputuskan langsung: {verdict}")
        return {
            "layer_used": "Layer 1 (Naive Bayes)",
            "nb_phishing_prob": round(phishing_prob, 4),
            "final_verdict": verdict,
            "confidence": round(max(phishing_prob, 1 - phishing_prob), 4),
            "reason": "Probabilitas Naive Bayes di luar area abu-abu.",
        }

if __name__ == "__main__":
    contoh_email = (
        "URGENT: Your account has been suspended due to suspicious activity. "
        "Please verify your password immediately at http://secure-login-update.example"
    )
    hasil = predict_email(contoh_email)
    print("\nHasil Deteksi:")
    for k, v in hasil.items():
        print(f"  {k}: {v}")
