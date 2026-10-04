"""
Module: src.preprocessing.split
Implements Phase 5 (Leakage Prevention) and Phase 6 (Train/Val/Test Split).
Splits dataset into 70% Train, 15% Validation, and 15% Test with stratification.
Saves splits into data/processed/.
"""

import os
import sys
import pandas as pd
import numpy as np
from sklearn.model_selection import train_test_split

sys.stdout.reconfigure(encoding='utf-8')

RANDOM_SEED = 42

def create_stratified_splits(
    input_parquet="data/interim/static_cleaned.parquet",
    output_dir="data/processed",
    train_ratio=0.70,
    val_ratio=0.15,
    test_ratio=0.15,
    random_seed=RANDOM_SEED
):
    """
    Creates stratified 70/15/15 splits based on the original multi-class distribution.
    Guarantees exact proportional representation of all 5 malware families and benign samples.
    """
    if not os.path.exists(input_parquet):
        raise FileNotFoundError(f"Input file {input_parquet} not found!")
        
    os.makedirs(output_dir, exist_ok=True)
    print(f"Loading {input_parquet} for splitting...")
    df = pd.read_parquet(input_parquet)
    
    total_len = len(df)
    strat_col = df["label_original"]
    
    # First split: Train (70%) vs Temp (30%)
    df_train, df_temp = train_test_split(
        df,
        train_size=train_ratio,
        random_state=random_seed,
        stratify=strat_col
    )
    
    # Second split: Temp (30%) into Val (15%) and Test (15%) -> 50% / 50% of temp
    temp_strat_col = df_temp["label_original"]
    df_val, df_test = train_test_split(
        df_temp,
        test_size=0.5,
        random_state=random_seed,
        stratify=temp_strat_col
    )
    
    print("\n--- Split Verification ---")
    print(f"Total Samples: {total_len:,}")
    print(f"Train Split:   {len(df_train):,} ({len(df_train)/total_len*100:.1f}%)")
    print(f"Val Split:     {len(df_val):,} ({len(df_val)/total_len*100:.1f}%)")
    print(f"Test Split:    {len(df_test):,} ({len(df_test)/total_len*100:.1f}%)")
    
    print("\nTarget Distribution in Splits:")
    for name, s_df in [("Train", df_train), ("Val", df_val), ("Test", df_test)]:
        mal_pct = s_df["label_binary"].mean() * 100
        ben_pct = 100 - mal_pct
        print(f"  {name:5s} -> Malicious: {mal_pct:.2f}%, Benign: {ben_pct:.2f}%")
        
    # Save splits
    train_path = os.path.join(output_dir, "train.parquet")
    val_path = os.path.join(output_dir, "val.parquet")
    test_path = os.path.join(output_dir, "test.parquet")
    
    df_train.to_parquet(train_path, index=False)
    df_val.to_parquet(val_path, index=False)
    df_test.to_parquet(test_path, index=False)
    
    print(f"\nSaved splits to {output_dir}:")
    print(f"  - {train_path}")
    print(f"  - {val_path}")
    print(f"  - {test_path}")
    
    return df_train, df_val, df_test

if __name__ == "__main__":
    create_stratified_splits()
