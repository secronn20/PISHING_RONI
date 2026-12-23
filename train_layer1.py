import os
import joblib
import pandas as pd
from dotenv import load_dotenv
from sklearn.model_selection import train_test_split
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.naive_bayes import MultinomialNB
from sklearn.metrics import accuracy_score, classification_report

load_dotenv()

DATASET_PATH = os.getenv("DATASET_PATH", "data/Phishing_Email.csv")
NB_MODEL_PATH = os.getenv("NB_MODEL_PATH", "models/nb_model.joblib")
VECTORIZER_PATH = os.getenv("VECTORIZER_PATH", "models/tfidf_vectorizer.joblib")

def train():
    print(f"Membaca dataset dari: {DATASET_PATH}")
    df = pd.read_csv(DATASET_PATH)
    df = df.dropna(subset=["Email Text"]).copy()
    df["label"] = df["Email Type"].map({"Safe Email": 0, "Phishing Email": 1})

    X_train, X_test, y_train, y_test = train_test_split(
        df["Email Text"].astype(str),
        df["label"],
        test_size=0.2,
        random_state=42,
        stratify=df["label"],
    )

    vectorizer = TfidfVectorizer(stop_words="english", max_features=10000, ngram_range=(1, 2))
    X_train_vec = vectorizer.fit_transform(X_train)
    X_test_vec = vectorizer.transform(X_test)

    model = MultinomialNB(alpha=0.5)
    model.fit(X_train_vec, y_train)

    y_pred = model.predict(X_test_vec)
    print(f"Akurasi Layer 1: {accuracy_score(y_test, y_pred):.4f}")
    print(classification_report(y_test, y_pred, target_names=["Safe Email", "Phishing Email"]))

    os.makedirs(os.path.dirname(NB_MODEL_PATH), exist_ok=True)
    joblib.dump(model, NB_MODEL_PATH)
    joblib.dump(vectorizer, VECTORIZER_PATH)
    print(f"Model disimpan ke {NB_MODEL_PATH} dan {VECTORIZER_PATH}")

if __name__ == "__main__":
    train()
