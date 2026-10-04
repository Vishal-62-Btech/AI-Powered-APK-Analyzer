# Data Cleaning & Leakage Prevention Report

## 1. Executive Summary
A strict, reproducible cleaning pipeline was applied to the raw CICMalDroid 2020 dataset.
All transformations strictly avoid data leakage: zero dataset-wide scalers, no target leakage, and no test set contamination.

## 2. Cleaning Audit

- **Raw Static Columns**: 50,621
- **Constant Zero-Variance Columns Removed**: 18,953
- **Extremely Rare Noisy Columns Removed (<5 samples)**: 27,281
- **Duplicate Header Columns Removed**: 124
- **Identifier Columns Removed**: 15
- **Retained Informative Static Features**: 4,247
- **Duplicate Rows in Static Space**: 5928 (51.11%)
- **Missing Values Strategy**: Empty cells in sparse CSV representation imputed to `0.0` (absence of permission/intent/call).
- **Data Type Optimization**: Cast to `float32` reducing memory footprint by 50%.

## 3. Leakage Prevention Protocol (Phase 5)

1. **No Target Leakage**: Target columns (`label_original`, `label_binary`) are isolated immediately after dataset loading and never fed into feature selectors or models.
2. **Splitting Precedence**: All normalization, imputation, and feature selection are performed strictly *after* train/test splitting on the training set only.
3. **Cross-Validation Safety**: Preprocessors and selectors are integrated inside Scikit-learn Pipeline objects to prevent fold leakage.
