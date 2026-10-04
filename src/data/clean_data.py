"""
Module: src.data.clean_data
Implements Phase 1 (Data Cleaning) and Phase 2 (Target Analysis).
Prepares interim cleaned datasets and records all cleaning decisions.
"""

import os
import sys
import csv
import json
import pandas as pd
import numpy as np

sys.stdout.reconfigure(encoding='utf-8')

def clean_dynamic_dataset(
    raw_path="feature_vectors_syscallsbinders_frequency_5_Cat.csv",
    output_dir="data/interim"
):
    """
    Cleans the dynamic system call and binder feature dataset.
    """
    os.makedirs(output_dir, exist_ok=True)
    os.makedirs("reports", exist_ok=True)
    
    print("Loading dynamic dataset for cleaning...")
    df = pd.read_csv(raw_path)
    initial_rows, initial_cols = df.shape
    
    # 1. Target Separation and Encoding
    if "Class" not in df.columns:
        raise ValueError("Missing 'Class' target column in dataset.")
        
    df["label_original"] = df["Class"].astype(int)
    # Binary mapping: Class 5 is BENIGN (0), Classes 1..4 are MALICIOUS (1)
    df["label_binary"] = (df["label_original"] != 5).astype(int)
    df = df.drop(columns=["Class"])
    
    # Check duplicates
    feature_cols = [c for c in df.columns if c not in ["label_original", "label_binary"]]
    duplicate_rows = df.duplicated(subset=feature_cols).sum()
    print(f"Detected duplicate feature rows in dynamic data: {duplicate_rows}")
    
    # Detect constant features
    removed_records = []
    constant_cols = []
    for c in feature_cols:
        if df[c].nunique() <= 1:
            constant_cols.append(c)
            removed_records.append({
                "feature_name": c,
                "dataset": "dynamic",
                "reason": "Constant / Zero Variance",
                "action": "Removed"
            })
            
    print(f"Detected constant columns in dynamic data: {len(constant_cols)}")
    df_cleaned = df.drop(columns=constant_cols)
    
    # Save cleaned interim dynamic dataset
    interim_path = os.path.join(output_dir, "dynamic_cleaned.parquet")
    df_cleaned.to_parquet(interim_path, index=False)
    print(f"Saved interim dynamic dataset: {interim_path} with shape {df_cleaned.shape}")
    
    return df_cleaned, removed_records

if __name__ == "__main__":
    df_clean, removed = clean_dynamic_dataset()
    print("Dynamic dataset cleaning complete.")
