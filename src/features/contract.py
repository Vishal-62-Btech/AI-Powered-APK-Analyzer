"""
Module: src.features.contract
Implements Phase 19: Real APK Feature Contract Engine.
Guarantees compatibility between Androguard static feature extraction and the trained model.
Handles missing features, extra features, ordering, data typing, and contract audit validation.
"""

import os
import json
from typing import Dict, Any, Tuple, Optional
import numpy as np
import pandas as pd

SCHEMA_PATH = os.path.join("models", "feature_schema.json")
MIN_RELIABLE_COVERAGE_PCT = 25.0  # Minimum feature coverage required for confident ML prediction


def load_feature_schema(schema_path=SCHEMA_PATH) -> Dict[str, Any]:
    """Loads the formal feature contract schema."""
    if not os.path.exists(schema_path):
        raise FileNotFoundError(f"Feature schema not found at {schema_path}. Train the pipeline first.")
    with open(schema_path, "r", encoding="utf-8") as f:
        return json.load(f)


def validate_feature_contract(
    extracted_apk_features,
    schema: Optional[Dict[str, Any]] = None,
    min_coverage_pct: float = MIN_RELIABLE_COVERAGE_PCT
) -> Dict[str, Any]:
    """
    Audits extracted features against the model's required 200-feature contract.
    Identifies matched, missing, and unexpected features, and computes coverage percentage.
    
    Returns:
    --------
    dict: Detailed contract audit including:
        - expected_features_count
        - matched_features_count
        - missing_features_count
        - unexpected_features_count
        - feature_coverage_percentage
        - compatibility_level ('HIGH', 'PARTIAL', 'LOW')
        - is_compatible (bool)
        - matched_features (list)
        - missing_features (list)
        - audit_summary (str)
    """
    if schema is None:
        schema = load_feature_schema()
        
    feature_order = schema["feature_order"]
    expected_set = {f.strip(" '\"") for f in feature_order}
    
    # Standardize input to dict
    if isinstance(extracted_apk_features, pd.DataFrame):
        input_dict = extracted_apk_features.iloc[0].to_dict()
    elif isinstance(extracted_apk_features, pd.Series):
        input_dict = extracted_apk_features.to_dict()
    elif isinstance(extracted_apk_features, dict):
        input_dict = extracted_apk_features
    else:
        raise TypeError(f"Expected dict, Series, or DataFrame, got {type(extracted_apk_features)}")
        
    extracted_keys = {str(k).strip(" '\"") for k in input_dict.keys()}
    
    matched = sorted(list(expected_set.intersection(extracted_keys)))
    missing = sorted(list(expected_set.difference(extracted_keys)))
    unexpected = sorted(list(extracted_keys.difference(expected_set)))
    
    expected_count = len(feature_order)
    matched_count = len(matched)
    missing_count = len(missing)
    coverage_pct = round((matched_count / max(expected_count, 1)) * 100, 2)
    
    if coverage_pct >= 60.0:
        compatibility_level = "HIGH"
        is_compatible = True
        summary = f"High feature coverage ({coverage_pct}%). Machine learning inference is well-calibrated."
    elif coverage_pct >= min_coverage_pct:
        compatibility_level = "PARTIAL"
        is_compatible = True
        summary = f"Partial feature coverage ({coverage_pct}%). Model operates with acceptable static telemetry."
    else:
        compatibility_level = "LOW"
        is_compatible = False
        summary = (
            f"Low feature coverage ({coverage_pct}%: {matched_count}/{expected_count} features matched). "
            f"The trained model expected {missing_count} dataset-specific features (AndroPyTool/CICMalDroid artifacts) "
            "that are absent in this APK. Predictions reflect training prior rather than active malicious payloads."
        )
        
    return {
        "expected_features_count": expected_count,
        "matched_features_count": matched_count,
        "missing_features_count": missing_count,
        "unexpected_features_count": len(unexpected),
        "feature_coverage_percentage": coverage_pct,
        "compatibility_level": compatibility_level,
        "is_compatible": is_compatible,
        "matched_features": matched,
        "missing_features": missing,
        "audit_summary": summary
    }


def build_model_input(extracted_apk_features, schema=None, return_audit: bool = False):
    """
    Transforms raw dictionary of extracted APK features (e.g. from Androguard)
    into the exact feature vector expected by the trained model.
    
    Parameters:
    -----------
    extracted_apk_features : dict or pd.DataFrame
        Dictionary mapping feature names to values extracted from an APK.
    schema : dict, optional
        Loaded schema dictionary. If None, loaded from models/feature_schema.json.
    return_audit : bool, default False
        If True, returns tuple: (vector, contract_audit_dict).
        If False, returns vector (shape 1, n_features) for backwards compatibility.
        
    Returns:
    --------
    np.ndarray or Tuple[np.ndarray, dict]
    """
    if schema is None:
        schema = load_feature_schema()
        
    feature_order = schema["feature_order"]
    defaults = schema.get("defaults", {})
    
    # Standardize input to dict
    if isinstance(extracted_apk_features, pd.DataFrame):
        input_dict = extracted_apk_features.iloc[0].to_dict()
    elif isinstance(extracted_apk_features, pd.Series):
        input_dict = extracted_apk_features.to_dict()
    elif isinstance(extracted_apk_features, dict):
        input_dict = extracted_apk_features
    else:
        raise TypeError(f"Expected dict, Series, or DataFrame, got {type(extracted_apk_features)}")
        
    clean_input = {str(k).strip(" '\""): v for k, v in input_dict.items()}
    
    # Construct exact ordered vector
    vector = np.zeros(len(feature_order), dtype=np.float32)
    
    for i, feat_name in enumerate(feature_order):
        clean_name = feat_name.strip(" '\"")
        if clean_name in clean_input:
            raw_val = clean_input[clean_name]
            try:
                vector[i] = float(raw_val)
            except (ValueError, TypeError):
                vector[i] = defaults.get(feat_name, 0.0)
        else:
            vector[i] = defaults.get(feat_name, 0.0)
            
    reshaped_vec = vector.reshape(1, -1)
    
    if return_audit:
        audit = validate_feature_contract(clean_input, schema=schema)
        return reshaped_vec, audit
        
    return reshaped_vec
