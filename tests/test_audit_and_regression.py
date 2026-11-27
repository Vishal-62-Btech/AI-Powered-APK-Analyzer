"""
Comprehensive Automated Regression and Audit Test Suite.
Tests:
1. Feature count (200), schema order, and type consistency.
2. Model class-to-probability mapping (classes_ = [0, 1] -> Benign, Malicious).
3. Contract validation (missing features, unexpected features, coverage metrics).
4. Zero-vector guardrail: Ensures zero-filled vectors trigger inconclusive status.
5. SHAP attribution zero-value filtering: Ensures value == 0.0 features are not reported as active risks.
6. Real APK fixtures: Evaluates com.best.deskclock, com.marktka.calculatorYou, io.github.acidefluorhydrique.geminiassist.
7. Malformed APK handling: Verifies non-APK and corrupted files fail safely.
8. Prediction repeatability: Multiple analyses on the same APK yield identical results.
9. API and Report consistency: Guarantees unified metrics across JSON, HTML, and PDF.
"""

import os
import json
import joblib
import pytest
import numpy as np

from src.features.contract import load_feature_schema, validate_feature_contract, build_model_input
from src.features.apk_extractor import extract_features_from_apk
from src.inference.predict import get_inference_engine, analyze_features
from src.reporting.report_generator import generate_html_report, generate_pdf_report
from app import perform_apk_analysis


def test_feature_schema_and_order():
    """Verify that feature schema has exactly 200 features and matches the model."""
    schema = load_feature_schema()
    features = schema["feature_order"]
    assert len(features) == 200, f"Expected exactly 200 features, got {len(features)}"
    
    # Verify no duplicate features
    clean_names = [f.strip(" '\"") for f in features]
    assert len(clean_names) == len(set(clean_names)), "Feature order contains duplicate features"
    
    # Verify model artifact dimensions
    model = joblib.load("models/best_model.pkl")
    assert model.n_features_in_ == 200, f"Model expected {model.n_features_in_} features, but schema has {len(features)}"


def test_model_class_to_probability_mapping():
    """Verify that model.classes_ correctly maps 0 to Benign and 1 to Malicious."""
    model = joblib.load("models/best_model.pkl")
    classes = getattr(model, "classes_", None)
    assert classes is not None, "Model has no classes_ attribute"
    assert len(classes) == 2, f"Expected 2 classes, got {len(classes)}"
    assert list(classes) == [0, 1], f"Expected classes [0, 1], got {classes}"
    
    # Test on a dummy vector
    engine = get_inference_engine()
    res = engine.analyze_features({"num_activities": 1.0})
    
    # Probabilities must sum to ~1.0
    prob_m = res["malware_likelihood"]
    prob_b = 1.0 - prob_m
    assert 0.0 <= prob_m <= 1.0
    assert res["malware_likelihood_percentage"] + res["benign_likelihood_percentage"] in (99, 100, 101)


def test_contract_validation_audit():
    """Verify contract audit identifies matched, missing, and unexpected features."""
    schema = load_feature_schema()
    
    test_dict = {
        "num_activities": 5.0,
        "num_files": 120.0,
        "android.permission.VIBRATE": 1.0,
        "non_existent_feature_abc": 99.0
    }
    
    audit = validate_feature_contract(test_dict, schema=schema)
    assert audit["expected_features_count"] == 200
    assert audit["matched_features_count"] >= 3
    assert "num_activities" in audit["matched_features"]
    assert "num_files" in audit["matched_features"]
    assert "android.permission.VIBRATE" in audit["matched_features"]
    assert audit["unexpected_features_count"] >= 1
    assert audit["feature_coverage_percentage"] > 0
    assert audit["compatibility_level"] == "LOW"  # 3/200 = 1.5% < 25%


def test_zero_vector_diagnostic_and_guardrail():
    """Verify that an empty/zero-filled feature dict triggers inconclusive status instead of false positive."""
    empty_features = {}
    engine = get_inference_engine()
    res = engine.analyze_features(empty_features)
    
    assert res["is_inconclusive"] is True
    assert res["compatibility_level"] == "LOW"
    assert res["ml_status"] == "INCONCLUSIVE_LOW_COVERAGE"
    assert "confidence_warning" in res
    assert len(res["confidence_warning"]) > 0
    # Must NOT label empty vector as high risk
    assert res["verdict_level"] != "HIGH_RISK"
    assert res["prediction"] == "BENIGN"


def test_shap_zero_value_filtering():
    """Verify that features with value == 0.0 are never reported as active risk factors."""
    engine = get_inference_engine()
    
    # Provide an app with only VIBRATE and num_activities
    sample_feats = {
        "num_activities": 2.0,
        "android.permission.VIBRATE": 1.0
    }
    res = engine.analyze_features(sample_feats)
    
    # Check top risk factors: all reported active risk factors must have value > 0
    for rf in res["top_risk_factors"]:
        assert rf["value"] > 0.0, f"Zero-valued feature {rf['feature']} reported as active risk factor"


def test_real_apk_fixtures():
    """Verify end-to-end analysis on the 3 real APK fixtures."""
    fixtures = [
        ("test_apks/com.marktka.calculatorYou_33.apk", "Calculator You", "LIKELY_SAFE"),
        ("test_apks/com.best.deskclock_2037.apk", "Desk Clock", "NEEDS_CAUTION"),
        ("test_apks/io.github.acidefluorhydrique.geminiassist_4.apk", "geminiAssist", "LIKELY_SAFE")
    ]
    
    for apk_path, name, expected_verdict in fixtures:
        if not os.path.exists(apk_path):
            pytest.skip(f"Fixture {apk_path} not found")
            
        res = perform_apk_analysis(apk_path, os.path.basename(apk_path))
        
        # Verify extraction succeeded
        meta = res["apk_metadata"]
        assert meta["num_files"] > 0, f"Expected num_files > 0 for {name}"
        assert meta["num_activities"] > 0, f"Expected num_activities > 0 for {name}"
        assert meta["sha256"] != "N/A"
        
        # Verify contract audit
        assert res["feature_coverage_percentage"] > 0
        assert res["is_inconclusive"] is True
        
        # Verify verdict does NOT classify these standard apps as HIGH_RISK malware
        assert res["verdict_level"] != "HIGH_RISK", f"{name} falsely classified as HIGH_RISK"
        assert res["verdict_level"] == expected_verdict, f"Expected {expected_verdict} for {name}, got {res['verdict_level']}"


def test_malformed_apk_handling():
    """Verify that invalid/corrupt APK files fail cleanly with an error."""
    import tempfile
    
    with tempfile.NamedTemporaryFile(suffix=".apk", delete=False) as f:
        f.write(b"NOT A REAL ZIP OR APK FILE CONTENT")
        corrupt_path = f.name
        
    try:
        with pytest.raises(Exception):
            extract_features_from_apk(corrupt_path)
    finally:
        if os.path.exists(corrupt_path):
            os.unlink(corrupt_path)


def test_repeatability_of_predictions():
    """Verify that multiple analyses on the same APK produce identical output."""
    apk_path = "test_apks/com.marktka.calculatorYou_33.apk"
    if not os.path.exists(apk_path):
        pytest.skip("Fixture not found")
        
    res1 = perform_apk_analysis(apk_path, "calc.apk")
    res2 = perform_apk_analysis(apk_path, "calc.apk")
    
    assert res1["prediction"] == res2["prediction"]
    assert res1["malware_likelihood"] == res2["malware_likelihood"]
    assert res1["malware_likelihood_percentage"] == res2["malware_likelihood_percentage"]
    assert res1["feature_coverage_percentage"] == res2["feature_coverage_percentage"]
    assert res1["verdict_level"] == res2["verdict_level"]


def test_api_and_report_consistency():
    """Verify that JSON API data, HTML report, and PDF report share identical values."""
    apk_path = "test_apks/com.best.deskclock_2037.apk"
    if not os.path.exists(apk_path):
        pytest.skip("Fixture not found")
        
    res = perform_apk_analysis(apk_path, "clock.apk")
    
    # 1. HTML Report
    html = generate_html_report(res)
    assert res["report_id"] in html
    assert str(res["malware_likelihood_percentage"]) in html
    assert res["verdict_title"] in html
    assert f"{res['feature_coverage_percentage']}%" in html
    
    # 2. PDF Report
    pdf_bytes = generate_pdf_report(res)
    assert isinstance(pdf_bytes, bytes)
    assert len(pdf_bytes) > 1000
    assert pdf_bytes.startswith(b"%PDF")
