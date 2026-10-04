"""
Module: src.features.contract
Implements Phase 19: Real APK Feature Contract Engine.
Guarantees compatibility between Androguard static feature extraction and the trained model.
Handles missing features, extra features, ordering, and data typing.
"""

import os
import json
import numpy as np
import pandas as pd

SCHEMA_PATH = os.path.join("models", "feature_schema.json")

def load_feature_schema(schema_path=SCHEMA_PATH):
    """Loads the formal feature contract schema."""
    if not os.path.exists(schema_path):
        raise FileNotFoundError(f"Feature schema not found at {schema_path}. Train the pipeline first.")
    with open(schema_path, "r", encoding="utf-8") as f:
        return json.load(f)

def build_model_input(extracted_apk_features, schema=None):
    """
    Transforms raw dictionary of extracted APK features (e.g. from Androguard)
    into the exact feature vector expected by the trained model.
    
    Parameters:
    -----------
    extracted_apk_features : dict or pd.DataFrame
        Dictionary mapping feature names to values extracted from an APK.
        Can contain extra features (safely ignored) or missing features (safely defaulted to 0.0).
    schema : dict, optional
        Loaded schema dictionary. If None, loaded from models/feature_schema.json.
        
    Returns:
    --------
    np.ndarray : 2D array of shape (1, n_features) matching schema['feature_order'] exactly.
    """
    if schema is None:
        schema = load_feature_schema()
        
    feature_order = schema["feature_order"]
    defaults = schema.get("defaults", {})
    feature_types = schema.get("feature_types", {})
    
    # Standardize input to dict
    if isinstance(extracted_apk_features, pd.DataFrame):
        input_dict = extracted_apk_features.iloc[0].to_dict()
    elif isinstance(extracted_apk_features, pd.Series):
        input_dict = extracted_apk_features.to_dict()
    elif isinstance(extracted_apk_features, dict):
        input_dict = extracted_apk_features
    else:
        raise TypeError(f"Expected dict, Series, or DataFrame, got {type(extracted_apk_features)}")
        
    # Standardize key names in input (strip quotes and spaces)
    clean_input = {k.strip(" '\""): v for k, v in input_dict.items()}
    
    # Construct exact ordered vector
    vector = np.zeros(len(feature_order), dtype=np.float32)
    
    for i, feat_name in enumerate(feature_order):
        clean_name = feat_name.strip(" '\"")
        if clean_name in clean_input:
            raw_val = clean_input[clean_name]
            try:
                vector[i] = float(raw_val)
            except (ValueError, TypeError):
                # Fallback to default if invalid conversion
                vector[i] = defaults.get(feat_name, 0.0)
        else:
            # Safe missing feature handling
            vector[i] = defaults.get(feat_name, 0.0)
            
    # Reshape to (1, n_features)
    return vector.reshape(1, -1)
