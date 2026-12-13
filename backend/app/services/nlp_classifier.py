"""TF-IDF + ML Scam-Message Classifier with scikit-learn and pure-Python fallback."""

from __future__ import annotations

import csv
import math
import re
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from app.core.config import get_settings

try:
    import joblib
    from sklearn.feature_extraction.text import TfidfVectorizer
    from sklearn.linear_model import LogisticRegression
    from sklearn.metrics import (
        accuracy_score,
        confusion_matrix,
        f1_score,
        precision_score,
        recall_score,
        roc_auc_score,
    )
    from sklearn.model_selection import StratifiedKFold, cross_val_predict
    from sklearn.pipeline import Pipeline

    SKLEARN_AVAILABLE = True
except ImportError:  # pragma: no cover
    SKLEARN_AVAILABLE = False


URGENCY_TERMS = {
    "immediately",
    "urgent",
    "today",
    "now",
    "limited",
    "slots",
    "expires",
    "within",
    "24 hours",
    "2 hours",
    "tonight",
    "last chance",
    "mandatory",
    "before 5 pm",
}

PAYMENT_LURE_TERMS = {
    "registration fee",
    "processing fee",
    "verification fee",
    "refundable",
    "deposit",
    "pay rs",
    "pay ₹",
    "upi pin",
    "scan qr",
    "scan this qr",
    "collect request",
    "advance",
    "clearance fee",
    "kit fee",
    "id card",
    "file charge",
    "stamp duty",
    "security deposit",
    "pay immediately",
}

CREDENTIAL_TERMS = {
    "otp",
    "cvv",
    "atm pin",
    "upi pin",
    "netbanking",
    "password",
    "aadhaar",
    "pan",
    "kyc",
    "anydesk",
    "quicksupport",
    "suspended",
    "blocked",
}

FAKE_JOB_TERMS = {
    "selected",
    "internship",
    "work from home",
    "wfh",
    "captcha",
    "typing job",
    "part time",
    "part-time",
    "offer letter",
    "stipend",
    "hiring",
    "recruiter",
    "onboarding",
}

STOP_WORDS = {
    "the",
    "is",
    "a",
    "an",
    "and",
    "or",
    "to",
    "for",
    "in",
    "on",
    "of",
    "your",
    "you",
    "are",
    "this",
    "that",
    "with",
    "from",
    "by",
    "at",
    "be",
    "will",
    "has",
    "have",
}


def clean_text(text: str) -> str:
    text = text.lower().strip()
    text = re.sub(r"https?://\S+", " url_token ", text)
    text = re.sub(r"\b[\w.\-]{2,}@[a-z]{2,}\b", " upi_token ", text)
    text = re.sub(r"(?:rs\.?|inr|₹)\s*\d+[\d,]*", " money_token ", text)
    text = re.sub(r"[^a-z0-9\s_]", " ", text)
    text = re.sub(r"\s+", " ", text).strip()
    return text


def _tokenize(cleaned: str) -> List[str]:
    words = [w for w in cleaned.split() if w not in STOP_WORDS and len(w) > 1]
    bigrams = [f"{words[i]}_{words[i + 1]}" for i in range(len(words) - 1)]
    return words + bigrams


class PurePythonTfidfClassifier:
    """Lightweight TF-IDF + Multinomial Naive Bayes fallback when scikit-learn is unavailable."""

    def __init__(self) -> None:
        self.idf: Dict[str, float] = {}
        self.class_log_prior: Dict[int, float] = {}
        self.feature_log_prob: Dict[int, Dict[str, float]] = {}
        self.default_log_prob: Dict[int, float] = {}
        self.category_tokens: Dict[str, Counter] = defaultdict(Counter)
        self.category_counts: Counter = Counter()

    def fit(self, texts: List[str], labels: List[int], categories: List[str]) -> None:
        tokenized = [_tokenize(clean_text(t)) for t in texts]
        n_docs = len(tokenized)
        df: Counter = Counter()
        for toks in tokenized:
            df.update(set(toks))

        self.idf = {tok: math.log((1 + n_docs) / (1 + freq)) + 1.0 for tok, freq in df.items()}
        vocab_size = max(1, len(self.idf))

        class_tfidf_sum: Dict[int, Counter] = {0: Counter(), 1: Counter()}
        class_counts: Counter = Counter(labels)

        for toks, label, cat in zip(tokenized, labels, categories):
            tf = Counter(toks)
            total_len = max(1, len(toks))
            for tok, count in tf.items():
                tfidf = (count / total_len) * self.idf.get(tok, 1.0)
                class_tfidf_sum[label][tok] += tfidf
            if label == 1:
                self.category_tokens[cat].update(toks)
                self.category_counts[cat] += 1

        for cls in (0, 1):
            self.class_log_prior[cls] = math.log((class_counts[cls] + 0.5) / (n_docs + 1.0))
            total_weight = sum(class_tfidf_sum[cls].values()) + vocab_size
            self.default_log_prob[cls] = math.log(1.0 / total_weight)
            self.feature_log_prob[cls] = {
                tok: math.log((class_tfidf_sum[cls][tok] + 1.0) / total_weight)
                for tok in self.idf
            }

    def predict_proba_one(self, text: str) -> float:
        toks = _tokenize(clean_text(text))
        if not toks:
            return 0.0
        scores: Dict[int, float] = {}
        for cls in (0, 1):
            score = self.class_log_prior[cls]
            for tok in toks:
                score += self.feature_log_prob[cls].get(tok, self.default_log_prob[cls])
            scores[cls] = score
        max_s = max(scores[0], scores[1])
        exp_0 = math.exp(scores[0] - max_s)
        exp_1 = math.exp(scores[1] - max_s)
        return exp_1 / (exp_0 + exp_1)

    def predict_category(self, text: str) -> str:
        toks = set(_tokenize(clean_text(text)))
        if not toks or not self.category_counts:
            return "other"
        best_cat = "other"
        best_score = -1.0
        for cat, counts in self.category_tokens.items():
            total = max(1, sum(counts.values()))
            overlap = sum(counts[t] / total for t in toks)
            if overlap > best_score:
                best_score = overlap
                best_cat = cat
        return best_cat


class ScamNLPClassifier:
    """Domain-specific NLP scam-message classifier and semantic rule analyzer."""

    def __init__(self) -> None:
        self.settings = get_settings()
        self.binary_pipeline: Optional[Any] = None
        self.category_pipeline: Optional[Any] = None
        self.fallback_model: Optional[PurePythonTfidfClassifier] = None
        self.is_trained: bool = False
        self.backend_name: str = "uninitialized"
        self.training_metrics: Dict[str, Any] = {}

    def _load_dataset(self) -> Tuple[List[str], List[int], List[str]]:
        dataset_path = Path(self.settings.DATASET_PATH)
        texts: List[str] = []
        labels: List[int] = []
        categories: List[str] = []
        with dataset_path.open("r", encoding="utf-8") as f:
            reader = csv.DictReader(f)
            for row in reader:
                texts.append(row["text"])
                labels.append(int(row["is_scam"]))
                categories.append(row["category"])
        return texts, labels, categories

    def train(self, force_retrain: bool = False) -> Dict[str, Any]:
        model_path = Path(self.settings.MODEL_PATH)
        if SKLEARN_AVAILABLE and not force_retrain and model_path.exists():
            bundle = joblib.load(model_path)
            self.binary_pipeline = bundle["binary_pipeline"]
            self.category_pipeline = bundle["category_pipeline"]
            self.training_metrics = bundle.get("metrics", {})
            self.backend_name = "scikit-learn"
            self.is_trained = True
            return self.training_metrics

        texts, labels, categories = self._load_dataset()
        cleaned = [clean_text(t) for t in texts]

        if SKLEARN_AVAILABLE:
            binary_pipe = Pipeline(
                [
                    ("tfidf", TfidfVectorizer(ngram_range=(1, 2), max_features=3000, sublinear_tf=True)),
                    ("clf", LogisticRegression(C=2.0, max_iter=1000, class_weight="balanced")),
                ]
            )
            scam_texts = [t for t, y in zip(cleaned, labels) if y == 1]
            scam_cats = [c for c, y in zip(categories, labels) if y == 1]
            cat_pipe = Pipeline(
                [
                    ("tfidf", TfidfVectorizer(ngram_range=(1, 2), max_features=2000)),
                    ("clf", LogisticRegression(C=2.0, max_iter=1000)),
                ]
            )

            # Stratified 5-fold cross-validation metrics
            skf = StratifiedKFold(n_splits=5, shuffle=True, random_state=42)
            probs = cross_val_predict(binary_pipe, cleaned, labels, cv=skf, method="predict_proba")[:, 1]
            preds = [1 if p >= 0.5 else 0 for p in probs]

            binary_pipe.fit(cleaned, labels)
            cat_pipe.fit(scam_texts, scam_cats)

            self.binary_pipeline = binary_pipe
            self.category_pipeline = cat_pipe
            self.backend_name = "scikit-learn"
            self.training_metrics = {
                "backend": "scikit-learn",
                "dataset_size": len(texts),
                "precision": round(float(precision_score(labels, preds, zero_division=0)), 4),
                "recall": round(float(recall_score(labels, preds, zero_division=0)), 4),
                "f1_score": round(float(f1_score(labels, preds, zero_division=0)), 4),
                "accuracy": round(float(accuracy_score(labels, preds)), 4),
                "roc_auc": round(float(roc_auc_score(labels, probs)), 4),
                "confusion_matrix": confusion_matrix(labels, preds).tolist(),
            }

            model_path.parent.mkdir(parents=True, exist_ok=True)
            joblib.dump(
                {
                    "binary_pipeline": binary_pipe,
                    "category_pipeline": cat_pipe,
                    "metrics": self.training_metrics,
                },
                model_path,
            )
        else:
            model = PurePythonTfidfClassifier()
            # Evaluate with 5-fold stratified split
            tp = fp = tn = fn = 0
            folds = 5
            pos_idx = [i for i, y in enumerate(labels) if y == 1]
            neg_idx = [i for i, y in enumerate(labels) if y == 0]
            for fold in range(folds):
                val_idx = set(pos_idx[fold::folds] + neg_idx[fold::folds])
                tr_texts = [texts[i] for i in range(len(texts)) if i not in val_idx]
                tr_labels = [labels[i] for i in range(len(texts)) if i not in val_idx]
                tr_cats = [categories[i] for i in range(len(texts)) if i not in val_idx]
                fold_model = PurePythonTfidfClassifier()
                fold_model.fit(tr_texts, tr_labels, tr_cats)
                for i in val_idx:
                    pred = 1 if fold_model.predict_proba_one(texts[i]) >= 0.5 else 0
                    actual = labels[i]
                    if pred == 1 and actual == 1:
                        tp += 1
                    elif pred == 1 and actual == 0:
                        fp += 1
                    elif pred == 0 and actual == 0:
                        tn += 1
                    else:
                        fn += 1

            model.fit(texts, labels, categories)
            self.fallback_model = model
            self.backend_name = "pure-python-tfidf-nb"
            prec = tp / (tp + fp) if (tp + fp) else 0.0
            rec = tp / (tp + fn) if (tp + fn) else 0.0
            f1 = (2 * prec * rec / (prec + rec)) if (prec + rec) else 0.0
            acc = (tp + tn) / max(1, tp + tn + fp + fn)
            self.training_metrics = {
                "backend": "pure-python-tfidf-nb",
                "dataset_size": len(texts),
                "precision": round(prec, 4),
                "recall": round(rec, 4),
                "f1_score": round(f1, 4),
                "accuracy": round(acc, 4),
                "confusion_matrix": [[tn, fp], [fn, tp]],
            }

        self.is_trained = True
        return self.training_metrics

    def ensure_trained(self) -> None:
        if not self.is_trained:
            self.train()

    def analyze_message(self, message: str) -> Dict[str, Any]:
        """Classify message, compute N = 100 * P(scam | text), and extract explainable signals."""
        self.ensure_trained()
        lower = message.lower()
        cleaned = clean_text(message)

        if self.binary_pipeline is not None:
            prob = float(self.binary_pipeline.predict_proba([cleaned])[0][1])
            predicted_cat = (
                str(self.category_pipeline.predict([cleaned])[0])
                if prob >= 0.45 and self.category_pipeline is not None
                else "legitimate"
            )
        elif self.fallback_model is not None:
            prob = float(self.fallback_model.predict_proba_one(message))
            predicted_cat = (
                self.fallback_model.predict_category(message) if prob >= 0.45 else "legitimate"
            )
        else:  # pragma: no cover
            prob = 0.0
            predicted_cat = "legitimate"

        signals: List[Dict[str, Any]] = []
        heuristic_boost = 0.0

        payment_hits = [t for t in PAYMENT_LURE_TERMS if t in lower]
        urgency_hits = [t for t in URGENCY_TERMS if t in lower]
        cred_hits = [t for t in CREDENTIAL_TERMS if t in lower]
        job_hits = [t for t in FAKE_JOB_TERMS if t in lower]

        # Official advisory safeguard: don't misclassify warnings like "never share OTP"
        is_awareness_advisory = any(
            phrase in lower
            for phrase in (
                "never share your pin",
                "never share your otp",
                "never share otp",
                "do not share otp",
                "do not share this otp",
                "never ask you to scan",
                "no fee is charged",
                "do not charge any fee",
                "official rbi advisory",
            )
        )

        if not is_awareness_advisory:
            if payment_hits:
                heuristic_boost += 0.22
                signals.append(
                    {
                        "component": "nlp",
                        "signal": f"Upfront payment / fee lure detected ({', '.join(payment_hits[:3])})",
                        "points": 20.0,
                        "explanation": "Message asks for an upfront fee, deposit, or UPI PIN/QR scan to claim a job or refund.",
                        "severity": "high",
                    }
                )
            if cred_hits:
                heuristic_boost += 0.18
                signals.append(
                    {
                        "component": "nlp",
                        "signal": f"Sensitive credential or remote-access request ({', '.join(cred_hits[:3])})",
                        "points": 25.0,
                        "explanation": "Message mentions OTP, PIN, CVV, Aadhaar/KYC, or remote screen-sharing apps.",
                        "severity": "high",
                    }
                )
            if urgency_hits:
                heuristic_boost += 0.10
                signals.append(
                    {
                        "component": "nlp",
                        "signal": f"Urgency / scarcity pressure ({', '.join(urgency_hits[:3])})",
                        "points": 10.0,
                        "explanation": "Psychological pressure ('immediately', 'limited slots', 'today') is a common social-engineering tactic.",
                        "severity": "medium",
                    }
                )
            if job_hits and payment_hits:
                predicted_cat = "fake_job"
                heuristic_boost += 0.12
                signals.append(
                    {
                        "component": "nlp",
                        "signal": "Fake job / internship registration-fee pattern",
                        "points": 18.0,
                        "explanation": "Combines recruitment/internship terminology with an upfront payment request.",
                        "severity": "critical",
                    }
                )
        else:
            prob = min(prob, 0.20)
            predicted_cat = "legitimate"

        combined_prob = min(0.99, max(0.01, prob * 0.75 + min(0.25, heuristic_boost) if not is_awareness_advisory else prob))
        if prob >= 0.7 and not signals:
            signals.append(
                {
                    "component": "nlp",
                    "signal": f"TF-IDF NLP classifier flagged {predicted_cat.replace('_', ' ')} pattern",
                    "points": round(combined_prob * 20.0, 1),
                    "explanation": f"Message language closely matches training samples in category '{predicted_cat}'.",
                    "severity": "high",
                }
            )

        nlp_score_n = round(100.0 * combined_prob, 2)
        return {
            "nlp_probability": round(combined_prob, 4),
            "nlp_score_n": nlp_score_n,
            "predicted_category": predicted_cat,
            "signals": signals,
        }


nlp_classifier = ScamNLPClassifier()

