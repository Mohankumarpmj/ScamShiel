"""Unit tests for TF-IDF NLP scam-message classifier and semantic heuristics."""

from app.services.nlp_classifier import nlp_classifier


def test_nlp_classifier_trains_and_meets_benchmarks():
    metrics = nlp_classifier.train(force_retrain=True)
    assert nlp_classifier.is_trained is True
    assert metrics["precision"] >= 0.80
    assert metrics["recall"] >= 0.80
    assert metrics["f1_score"] >= 0.80


def test_fake_internship_message_flagged_high():
    res = nlp_classifier.analyze_message(
        "Congratulations! You are selected for Infosys WFH internship. "
        "Pay Rs 499 registration fee immediately via UPI hr@ybl to confirm slot."
    )
    assert res["nlp_score_n"] >= 65.0
    assert res["predicted_category"] == "fake_job"
    assert len(res["signals"]) >= 1


def test_legitimate_university_message_stays_low():
    res = nlp_classifier.analyze_message(
        "Reminder: Submit your final semester project report PDF on the university LMS portal before Friday 5 PM."
    )
    assert res["nlp_score_n"] < 45.0
    assert res["predicted_category"] == "legitimate"


def test_suspicious_message_without_url_is_classified():
    res = nlp_classifier.analyze_message(
        "Pay Rs 499 registration fee today to confirm internship"
    )
    assert res["nlp_score_n"] >= 65.0


def test_otp_awareness_message_stays_low():
    res = nlp_classifier.analyze_message("Never share your OTP")
    assert res["nlp_score_n"] < 25.0
    assert res["predicted_category"] == "legitimate"

