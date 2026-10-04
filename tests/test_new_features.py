"""
Unit tests for the 5 upgraded features:
1. Permission Risk Analyzer
2. Malware Family Classification (Pluggable architecture & Observed indicators)
3. AI Security Explanation (evidence-bound reasoning)
4. APK Security Reports (HTML and PDF generation)
5. Web App Dashboard & Report Download Endpoints
"""

import os
import pytest
from fastapi.testclient import TestClient

from src.features.permission_analyzer import analyze_apk_permissions
from src.inference.family_classifier import analyze_malware_family, PluggableMLFamilyClassifier
from src.explainability.security_explainer import generate_ai_security_explanation
from src.reporting.report_generator import generate_html_report, generate_pdf_report
import app as main_app

client = TestClient(main_app.app)


def test_permission_risk_analyzer_categorization():
    """Verify that permissions are categorized into Critical, High, Medium, Low."""
    sample_perms = [
        "android.permission.SEND_SMS",
        "android.permission.RECEIVE_BOOT_COMPLETED",
        "android.permission.READ_EXTERNAL_STORAGE",
        "android.permission.VIBRATE",
        "android.permission.INTERNET"
    ]
    res = analyze_apk_permissions(sample_perms)

    assert "summary" in res
    assert res["summary"]["critical_count"] >= 2  # SEND_SMS, RECEIVE_BOOT_COMPLETED
    assert res["summary"]["high_count"] >= 1      # READ_EXTERNAL_STORAGE
    assert res["summary"]["medium_count"] >= 1    # VIBRATE
    assert res["summary"]["low_count"] >= 1       # INTERNET
    assert res["summary"]["total"] == 5

    assert "distribution" in res
    assert res["distribution"]["critical_pct"] == 40.0

    assert "most_suspicious" in res
    assert len(res["most_suspicious"]) >= 2
    # Verify first suspicious permission has explanation and abuse vectors
    top_susp = res["most_suspicious"][0]
    assert "explanation" in top_susp
    assert "potential_abuse" in top_susp
    assert len(top_susp["potential_abuse"]) > 0
    assert "why_requested" in top_susp
    assert "contribution_score" in top_susp

    # Compound risk check: SEND_SMS + RECEIVE_BOOT_COMPLETED triggers SMS Trojan pattern
    assert len(res["compound_risks"]) >= 1
    compound_names = [c["name"] for c in res["compound_risks"]]
    assert any("SMS" in name for name in compound_names)


def test_malware_family_classification_architecture():
    """Verify pluggable architecture and observed indicators."""
    classifier = PluggableMLFamilyClassifier()
    # When no family model weights exist, it reports honest status
    ml_res = classifier.predict(None, {})
    assert ml_res["available"] is False
    assert "Not available for the current model" in ml_res["status"]

    # Verify observed indicators detection
    feature_dict = {"num_activities": 2, "num_services": 1, "JAVA_REFLECTION": 1}
    metadata_dict = {
        "permissions": ["android.permission.SEND_SMS", "android.permission.RECEIVE_SMS"],
        "intent_actions": ["android.provider.Telephony.SMS_RECEIVED"],
        "activities": [],
        "services": [],
        "receivers": []
    }
    fam_res = analyze_malware_family(
        input_vector=None,
        feature_dict=feature_dict,
        metadata_dict=metadata_dict,
        binary_prediction="MALICIOUS",
        binary_confidence=0.92
    )

    assert fam_res["binary_prediction"] == "MALICIOUS"
    assert "Not determined by the current model" in fam_res["likely_category"]
    assert len(fam_res["relevant_indicators"]) >= 1
    assert len(fam_res["potential_behaviors"]) >= 1


def test_ai_security_explanation():
    """Verify AI-generated security explanation structure and facts."""
    inf_res = {
        "prediction": "MALICIOUS",
        "risk_score": 0.88,
        "risk_score_percentage": 88,
        "threshold": 0.50,
        "top_risk_factors": [
            {"feature": "SEND_SMS", "shap_impact": 0.45}
        ]
    }
    perm_res = {
        "summary": {"critical_count": 1, "high_count": 1, "medium_count": 0, "low_count": 1, "total": 3},
        "distribution": {"critical_pct": 33.3, "high_pct": 33.3, "medium_pct": 0, "low_pct": 33.3},
        "most_suspicious": [
            {"short_name": "SEND_SMS", "risk_level": "CRITICAL", "explanation": "Sends SMS messages"}
        ],
        "compound_risks": []
    }
    fam_res = {
        "likely_category": "SMS Malware",
        "relevant_indicators": ["SEND_SMS declared"],
        "potential_behaviors": ["Premium SMS toll fraud"]
    }
    meta_dict = {
        "app_name": "TestApp",
        "package_name": "com.test.malware",
        "version_code": 1,
        "version_name": "1.0",
        "num_permissions": 3,
        "num_activities": 1,
        "num_services": 0,
        "num_receivers": 0,
        "is_signed": True,
        "sha256": "abc123def456"
    }
    feat_dict = {"JAVA_REFLECTION": 0}

    exp = generate_ai_security_explanation(inf_res, perm_res, fam_res, meta_dict, feat_dict)

    assert "overall_assessment" in exp
    assert "HIGH RISK" in exp["overall_assessment"]
    assert "why_assessed" in exp
    assert "com.test.malware" in exp["why_assessed"]
    assert "top_evidence" in exp
    assert len(exp["top_evidence"]) >= 1
    assert "potential_implications" in exp
    assert len(exp["potential_implications"]) >= 1
    assert "recommended_action" in exp
    assert "DO NOT INSTALL" in exp["recommended_action"]
    assert "technical_analysis" in exp
    assert exp["technical_analysis"]["decision_threshold"] == 0.50


def test_report_generation_html_and_pdf():
    """Verify downloadable HTML and PDF report generation."""
    sample_data = {
        "report_id": "test1234",
        "filename": "sample_app.apk",
        "prediction": "MALICIOUS",
        "risk_score_percentage": 88,
        "model_name": "Extra Trees Classifier",
        "threshold": 0.50,
        "features_used": 200,
        "apk_metadata": {
            "package_name": "com.example.malware",
            "version_name": "1.0",
            "version_code": 1,
            "file_size_human": "2.4 MB",
            "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            "is_signed": True,
            "target_sdk": "33",
            "min_sdk": "21"
        },
        "ai_explanation": {
            "overall_assessment": "HIGH RISK — Malicious Threat Detected",
            "why_assessed": "The app was assessed as high risk due to sensitive permissions.",
            "top_evidence": ["Declared SEND_SMS permission"],
            "potential_implications": ["Unauthorized SMS billing"],
            "recommended_action": "Do not install this application."
        },
        "permission_analysis": {
            "summary": {"critical_count": 1, "high_count": 0, "medium_count": 0, "low_count": 1, "total": 2},
            "distribution": {"critical_pct": 50, "high_pct": 0, "medium_pct": 0, "low_pct": 50},
            "permissions_detail": [
                {
                    "name": "android.permission.SEND_SMS",
                    "short_name": "SEND_SMS",
                    "risk_level": "CRITICAL",
                    "explanation": "Allows sending SMS",
                    "potential_abuse": ["SMS fraud"]
                }
            ]
        },
        "family_analysis": {
            "likely_category": "SMS Malware (Observed)",
            "relevant_indicators": ["SEND_SMS declared"]
        },
        "top_risk_factors": [
            {"feature": "SEND_SMS", "shap_impact": 0.35}
        ]
    }

    # HTML Report
    html = generate_html_report(sample_data)
    assert "<!DOCTYPE html>" in html
    assert "com.example.malware" in html
    assert "HIGH RISK" in html or "MALICIOUS" in html

    # PDF Report
    pdf_bytes = generate_pdf_report(sample_data)
    assert isinstance(pdf_bytes, bytes)
    assert len(pdf_bytes) > 1000
    assert pdf_bytes.startswith(b"%PDF")


def test_report_endpoints():
    """Verify report downloading endpoints in FastAPI."""
    # Seed cache with mock report
    mock_id = "mockreport1"
    main_app.REPORTS_CACHE[mock_id] = {
        "report_id": mock_id,
        "filename": "test.apk",
        "prediction": "BENIGN",
        "risk_score_percentage": 5,
        "model_name": "Extra Trees Classifier",
        "apk_metadata": {
            "package_name": "com.safe.app",
            "version_name": "1.0",
            "version_code": 1,
            "sha256": "1111222233334444",
            "is_signed": True
        },
        "ai_explanation": {
            "overall_assessment": "LOW RISK",
            "why_assessed": "App is clean.",
            "top_evidence": [],
            "potential_implications": [],
            "recommended_action": "Safe to install."
        },
        "permission_analysis": {
            "summary": {"critical_count": 0, "high_count": 0, "medium_count": 0, "low_count": 1, "total": 1},
            "distribution": {"critical_pct": 0, "high_pct": 0, "medium_pct": 0, "low_pct": 100},
            "permissions_detail": []
        },
        "family_analysis": {
            "likely_category": "None",
            "relevant_indicators": []
        },
        "top_risk_factors": []
    }

    # Test HTML endpoint
    res_html = client.get(f"/api/report/{mock_id}/html")
    assert res_html.status_code == 200
    assert "text/html" in res_html.headers["content-type"]
    assert "com.safe.app" in res_html.text

    # Test PDF endpoint
    res_pdf = client.get(f"/api/report/{mock_id}/pdf")
    assert res_pdf.status_code == 200
    assert "application/pdf" in res_pdf.headers["content-type"]
    assert res_pdf.content.startswith(b"%PDF")

    # Test invalid report ID
    res_404 = client.get("/api/report/nonexistent/pdf")
    assert res_404.status_code == 404
