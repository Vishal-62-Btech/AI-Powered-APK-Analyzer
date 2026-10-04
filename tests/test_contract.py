"""
Unit tests for Real APK Feature Compatibility Contract Engine.
"""

import os
import pytest
import numpy as np
from src.features.contract import build_model_input

def test_build_model_input_schema_alignment():
    """Verify build_model_input produces exact vector matching schema."""
    dummy_schema = {
        "feature_order": ["android.permission.INTERNET", "android.permission.SEND_SMS", "num_activities"],
        "defaults": {
            "android.permission.INTERNET": 0.0,
            "android.permission.SEND_SMS": 0.0,
            "num_activities": 0.0
        },
        "feature_types": {
            "android.permission.INTERNET": "binary",
            "android.permission.SEND_SMS": "binary",
            "num_activities": "numerical"
        }
    }
    
    # 1. Normal input with recognized features
    raw_input = {
        "android.permission.INTERNET": 1,
        "num_activities": 5
    }
    
    vec = build_model_input(raw_input, schema=dummy_schema)
    assert vec.shape == (1, 3)
    assert vec[0, 0] == 1.0  # INTERNET
    assert vec[0, 1] == 0.0  # SEND_SMS (missing -> defaulted)
    assert vec[0, 2] == 5.0  # num_activities

def test_build_model_input_extra_features_handled_safely():
    """Verify extra/unknown features from APK extraction are ignored safely."""
    dummy_schema = {
        "feature_order": ["android.permission.INTERNET"],
        "defaults": {"android.permission.INTERNET": 0.0}
    }
    
    raw_input = {
        "android.permission.INTERNET": 1,
        "unexpected_extra_custom_permission": 1,
        "random_obfuscated_tag": "something"
    }
    
    vec = build_model_input(raw_input, schema=dummy_schema)
    assert vec.shape == (1, 1)
    assert vec[0, 0] == 1.0

def test_build_model_input_invalid_values_fallback():
    """Verify invalid strings or corrupted entries fallback to default safely."""
    dummy_schema = {
        "feature_order": ["num_activities"],
        "defaults": {"num_activities": 0.0}
    }
    
    raw_input = {"num_activities": "NOT_A_NUMBER"}
    vec = build_model_input(raw_input, schema=dummy_schema)
    assert vec.shape == (1, 1)
    assert vec[0, 0] == 0.0
