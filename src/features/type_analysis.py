"""
Module: src.features.type_analysis
Implements Phase 3: Automatic Feature Type Classification.
Analyzes features and categorizes them into Binary, Count, Categorical, Metadata, and Identifier.
Generates reports/feature_type_analysis.csv.
"""

import os
import sys
import pandas as pd
import numpy as np

sys.stdout.reconfigure(encoding='utf-8')

def analyze_feature_types(
    parquet_path="data/interim/static_cleaned.parquet",
    output_csv="reports/feature_type_analysis.csv"
):
    """
    Classifies each feature in the dataset into specific structural categories:
    Binary, Numerical/Count, Metadata, Identifier, Constant.
    """
    if not os.path.exists(parquet_path):
        print(f"File {parquet_path} not found yet.")
        return None
        
    print(f"Reading {parquet_path} for feature type analysis...")
    df = pd.read_parquet(parquet_path)
    
    records = []
    total_samples = len(df)
    
    for col in df.columns:
        if col in ["label_original", "label_binary"]:
            continue
            
        series = df[col]
        n_unique = series.nunique()
        missing_pct = round(series.isna().mean() * 100, 2)
        unique_vals = set(series.unique()[:10])
        
        # Determine feature type
        is_binary = unique_vals.issubset({0.0, 1.0, 0, 1}) or n_unique == 2
        
        if n_unique <= 1:
            feat_type = "Constant"
            recommendation = "Remove"
        elif is_binary:
            feat_type = "Binary Indicator"
            recommendation = "Keep"
        elif any(k in col.lower() for k in ["num_", "count", "size", "version_code"]):
            feat_type = "Numerical Count / Metadata"
            recommendation = "Scale & Keep"
        elif np.issubdtype(series.dtype, np.number):
            feat_type = "Numerical / Frequency"
            recommendation = "Keep"
        else:
            feat_type = "Categorical / Text"
            recommendation = "Encode"
            
        is_id = any(k in col.lower() for k in ["unnamed", "id", "hash", "index"]) and n_unique > total_samples * 0.9
        is_leak = col.lower() in ["class", "label", "target", "malware"]
        
        records.append({
            "feature_name": col,
            "datatype": str(series.dtype),
            "feature_type": feat_type,
            "unique_count": n_unique,
            "missing_percentage": missing_pct,
            "likely_identifier": bool(is_id),
            "likely_leakage": bool(is_leak),
            "recommendation": recommendation
        })
        
    res_df = pd.DataFrame(records)
    os.makedirs(os.path.dirname(output_csv), exist_ok=True)
    res_df.to_csv(output_csv, index=False)
    print(f"Saved {output_csv} with {len(res_df)} features classified.")
    
    print("\nFeature Type Distribution:")
    print(res_df["feature_type"].value_counts())
    
    return res_df

if __name__ == "__main__":
    analyze_feature_types()
