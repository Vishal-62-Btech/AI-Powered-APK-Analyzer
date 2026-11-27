"""
Unit tests for production inference API, feature contract, and SHAP explanations.
"""

import os
import pytest
from src.inference.predict import analyze_features


def test_analyze_features_structure():
    """Verify that analyze_features returns all required production fields."""
    if not os.path.exists("models/best_model.pkl"):
        pytest.skip("Model not trained yet.")
        
    sample_apk_features = {
        "android.permission.INTERNET": 1,
        "android.permission.SEND_SMS": 1,
        "android.permission.READ_PHONE_STATE": 1,
        "android.permission.RECEIVE_BOOT_COMPLETED": 1,
        "android.intent.action.BOOT_COMPLETED": 1
    }
    
    result = analyze_features(sample_apk_features)
    
    assert "prediction" in result
    assert result["prediction"] in ["MALICIOUS", "BENIGN", "NEEDS_CAUTION"]
    assert "raw_prediction" in result
    assert result["raw_prediction"] in ["MALICIOUS", "BENIGN"]
    assert "risk_score" in result
    assert 0.0 <= result["risk_score"] <= 1.0
    assert "risk_score_percentage" in result
    assert 0 <= result["risk_score_percentage"] <= 100
    assert "threshold" in result
    assert "top_risk_factors" in result
    assert isinstance(result["top_risk_factors"], list)
    assert "explanation" in result
    assert isinstance(result["explanation"], str)
    assert "features_used" in result
    assert "contract_audit" in result
    assert "feature_coverage_percentage" in result
    assert "is_inconclusive" in result
