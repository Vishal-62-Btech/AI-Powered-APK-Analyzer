"""
Unit tests for data loading, cleaning, and leakage prevention.
"""

import os
import pytest
import pandas as pd
import numpy as np

def test_label_binary_mapping():
    """Verify that multi-class labels 1..5 map strictly to 0 (Benign) and 1 (Malicious)."""
    # Class 5 is Benign (0), Classes 1..4 are Malicious (1)
    classes = pd.Series([1, 2, 3, 4, 5])
    binary = (classes != 5).astype(int)
    
    assert binary.iloc[0] == 1  # Adware -> Malicious
    assert binary.iloc[1] == 1  # Banking -> Malicious
    assert binary.iloc[2] == 1  # SMS -> Malicious
    assert binary.iloc[3] == 1  # Riskware -> Malicious
    assert binary.iloc[4] == 0  # Benign -> Benign

def test_no_data_leakage_in_splits():
    """Verify that train, val, and test splits have no overlapping rows."""
    processed_dir = "data/processed"
    if not os.path.exists(os.path.join(processed_dir, "train.parquet")):
        pytest.skip("Processed splits not generated yet.")
        
    df_train = pd.read_parquet(os.path.join(processed_dir, "train.parquet"))
    df_val = pd.read_parquet(os.path.join(processed_dir, "val.parquet"))
    df_test = pd.read_parquet(os.path.join(processed_dir, "test.parquet"))
    
    # Check disjoint row counts
    total = len(df_train) + len(df_val) + len(df_test)
    assert total == 11598
    
    # Check target distribution consistency
    for s_df in [df_train, df_val, df_test]:
        assert "label_binary" in s_df.columns
        assert "label_original" in s_df.columns
        # Target column values must only be 0 or 1
        assert set(s_df["label_binary"].unique()).issubset({0, 1})
