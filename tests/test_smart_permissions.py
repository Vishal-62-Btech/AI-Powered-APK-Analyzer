"""
Unit tests for Smart Permission Analyzer in APKDefender 2.0.
Verifies 5-category classification, plain-English explanations,
legitimate app context awareness, and suspicious compound combinations.
"""

import pytest
from src.features.permission_analyzer import analyze_apk_permissions


def test_smart_permission_categories():
    """Verify that permissions are categorized into the 5 smart tiers."""
    declared = [
        "android.permission.SEND_SMS",          # High Risk
        "android.permission.RECORD_AUDIO",      # Medium Risk
        "android.permission.INTERNET",          # Low Risk
        "android.permission.SET_ALARM",         # Context Dependent
        "com.custom.vendor.SPECIAL_ACCESS"      # Unclassified
    ]

    result = analyze_apk_permissions(declared)
    smart_cats = result.get("smart_categories", {})

    assert "high_risk" in smart_cats
    assert "medium_risk" in smart_cats
    assert "low_risk" in smart_cats
    assert "context_dependent" in smart_cats
    assert "unclassified" in smart_cats

    assert smart_cats["high_risk"]["count"] >= 1
    assert smart_cats["medium_risk"]["count"] >= 1
    assert smart_cats["low_risk"]["count"] >= 1
    assert smart_cats["context_dependent"]["count"] >= 1
    assert smart_cats["unclassified"]["count"] >= 1


def test_legitimate_context_clock_alarm():
    """Verify that Alarm/Clock apps are recognized for legitimate permission usage."""
    declared = [
        "android.permission.SET_ALARM",
        "android.permission.SCHEDULE_EXACT_ALARM",
        "android.permission.WAKE_LOCK"
    ]
    apk_context = {
        "package_name": "com.google.android.deskclock",
        "app_name": "Clock",
        "permissions": declared
    }

    result = analyze_apk_permissions(declared, apk_context=apk_context)
    ctx_eval = result.get("context_evaluation", {})

    assert ctx_eval["legitimate_context_detected"] is True
    assert "alarm" in ctx_eval["explanation"].lower() or "clock" in ctx_eval["explanation"].lower()


def test_suspicious_combination_sms_fraud():
    """Verify detection of suspicious combination: SEND_SMS + READ_SMS."""
    declared = [
        "android.permission.SEND_SMS",
        "android.permission.READ_SMS"
    ]

    result = analyze_apk_permissions(declared)
    combos = result.get("suspicious_combinations", [])
    
    rule_names = [c["rule_name"] for c in combos]
    assert "COMBO_SMS_FRAUD" in rule_names


def test_suspicious_combination_contacts_exfil():
    """Verify detection of suspicious combination: READ_CONTACTS + INTERNET."""
    declared = [
        "android.permission.READ_CONTACTS",
        "android.permission.INTERNET"
    ]

    result = analyze_apk_permissions(declared)
    combos = result.get("suspicious_combinations", [])
    
    rule_names = [c["rule_name"] for c in combos]
    assert "COMBO_CONTACTS_EXFIL" in rule_names


def test_suspicious_combination_audio_exfil():
    """Verify detection of suspicious combination: RECORD_AUDIO + INTERNET."""
    declared = [
        "android.permission.RECORD_AUDIO",
        "android.permission.INTERNET"
    ]

    result = analyze_apk_permissions(declared)
    combos = result.get("suspicious_combinations", [])
    
    rule_names = [c["rule_name"] for c in combos]
    assert "COMBO_AUDIO_EXFIL" in rule_names


def test_backward_compatibility_preserved():
    """Verify that existing keys (critical_count, high_count, etc.) remain intact."""
    declared = [
        "android.permission.SEND_SMS",
        "android.permission.INTERNET"
    ]

    result = analyze_apk_permissions(declared)
    summary = result.get("summary", {})

    assert "total" in summary
    assert "critical_count" in summary
    assert "high_count" in summary
    assert "medium_count" in summary
    assert "low_count" in summary
    assert "most_suspicious" in result
    assert "permissions_detail" in result
