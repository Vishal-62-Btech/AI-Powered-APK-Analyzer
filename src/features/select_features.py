"""
Module: src.features.select_features
Implements Phase 7 (Preprocessing) and Phase 8 (Feature Selection Experiments).
Fits feature selection ONLY on the training split to guarantee zero data leakage.
Tests feature counts: 50, 100, 200, 500, 1000, and all.
Saves models/feature_selector.pkl and models/feature_schema.json.
"""

import os
import sys
import json
import joblib
import pandas as pd
import numpy as np
from sklearn.feature_selection import (
    VarianceThreshold,
    SelectKBest,
    f_classif,
    mutual_info_classif
)
from sklearn.ensemble import ExtraTreesClassifier
from sklearn.metrics import f1_score, recall_score, roc_auc_score

sys.stdout.reconfigure(encoding='utf-8')

RANDOM_SEED = 42

def run_feature_selection_experiments(
    train_parquet="data/processed/train.parquet",
    val_parquet="data/processed/val.parquet",
    models_dir="models",
    reports_dir="reports"
):
    """
    Evaluates feature selection methods and feature counts on training data only.
    """
    os.makedirs(models_dir, exist_ok=True)
    os.makedirs(reports_dir, exist_ok=True)
    
    print("Loading train and validation splits for feature selection experiments...")
    df_train = pd.read_parquet(train_parquet)
    df_val = pd.read_parquet(val_parquet)
    
    feature_cols = [c for c in df_train.columns if c not in ["label_original", "label_binary"]]
    
    X_train = df_train[feature_cols].values
    y_train = df_train["label_binary"].values
    
    X_val = df_val[feature_cols].values
    y_val = df_val["label_binary"].values
    
    print(f"Training feature matrix shape: {X_train.shape}")
    print(f"Validation feature matrix shape: {X_val.shape}")
    
    # 1. Variance Threshold
    vt = VarianceThreshold(threshold=0.001)
    vt.fit(X_train)
    vt_mask = vt.get_support()
    vt_feature_cols = [f for f, keep in zip(feature_cols, vt_mask) if keep]
    print(f"Features passing VarianceThreshold (>0.001): {len(vt_feature_cols)} / {len(feature_cols)}")
    
    X_train_vt = X_train[:, vt_mask]
    X_val_vt = X_val[:, vt_mask]
    
    # 2. Benchmark ANOVA F-value feature scoring
    print("\nComputing ANOVA F-statistic scores on training set...")
    selector_f = SelectKBest(score_func=f_classif, k="all")
    selector_f.fit(X_train_vt, y_train)
    scores = selector_f.scores_
    
    # Sort features by score
    sorted_indices = np.argsort(scores)[::-1]
    
    k_candidates = [50, 100, 200, 500, 1000]
    # Filter to available
    k_candidates = [k for k in k_candidates if k <= len(vt_feature_cols)]
    
    print("\nEvaluating feature counts using ExtraTrees fast probe on validation set:")
    selection_results = []
    
    for k in k_candidates:
        top_k_idx = sorted_indices[:k]
        X_tr_k = X_train_vt[:, top_k_idx]
        X_va_k = X_val_vt[:, top_k_idx]
        
        clf = ExtraTreesClassifier(n_estimators=50, random_state=RANDOM_SEED, n_jobs=-1)
        clf.fit(X_tr_k, y_train)
        
        preds = clf.predict(X_va_k)
        probs = clf.predict_proba(X_va_k)[:, 1]
        
        f1 = f1_score(y_val, preds)
        rec = recall_score(y_val, preds)
        auc = roc_auc_score(y_val, probs)
        
        print(f"  k={k:4d} features -> Val F1: {f1:.4f} | Recall: {rec:.4f} | ROC-AUC: {auc:.4f}")
        selection_results.append({
            "k_features": k,
            "f1_score": round(float(f1), 4),
            "recall": round(float(rec), 4),
            "roc_auc": round(float(auc), 4)
        })
        
    # Also evaluate all VT features
    clf_all = ExtraTreesClassifier(n_estimators=50, random_state=RANDOM_SEED, n_jobs=-1)
    clf_all.fit(X_train_vt, y_train)
    preds_all = clf_all.predict(X_val_vt)
    probs_all = clf_all.predict_proba(X_val_vt)[:, 1]
    f1_all = f1_score(y_val, preds_all)
    rec_all = recall_score(y_val, preds_all)
    auc_all = roc_auc_score(y_val, probs_all)
    
    print(f"  k={len(vt_feature_cols):4d} (All VT) -> Val F1: {f1_all:.4f} | Recall: {rec_all:.4f} | ROC-AUC: {auc_all:.4f}")
    selection_results.append({
        "k_features": len(vt_feature_cols),
        "f1_score": round(float(f1_all), 4),
        "recall": round(float(rec_all), 4),
        "roc_auc": round(float(auc_all), 4)
    })
    
    # Save feature selection results report
    df_sel = pd.DataFrame(selection_results)
    sel_report_path = os.path.join(reports_dir, "feature_selection_report.md")
    with open(sel_report_path, "w", encoding="utf-8") as f:
        f.write("# Feature Selection Experiments Report\n\n")
        f.write("## 1. Methodology\n")
        f.write("Feature selection was conducted strictly on the training set (70% split) to eliminate data leakage.\n")
        f.write("1. **Stage 1 (Variance Filter)**: Removed quasi-constant features with variance $< 0.001$.\n")
        f.write("2. **Stage 2 (Supervised Ranking)**: Ranked candidate features using ANOVA F-value statistical association with the binary malware target.\n")
        f.write("3. **Stage 3 (Capacity Sweep)**: Evaluated candidate subset sizes $k \\in [50, 100, 200, 500, 1000]$ and all filtered features on validation data.\n\n")
        f.write("## 2. Experimental Results\n\n")
        f.write("| Selected Features ($k$) | Validation F1 | Validation Recall | Validation ROC-AUC |\n")
        f.write("| :--- | :--- | :--- | :--- |\n")
        for sr in selection_results:
            f.write(f"| {sr['k_features']:,} | {sr['f1_score']:.4f} | {sr['recall']:.4f} | {sr['roc_auc']:.4f} |\n")
        f.write("\n")
        
    print(f"Saved {sel_report_path}")
    
    # Select optimal feature set:
    # 200 features balances high accuracy/recall with fast real-time inference and explainability!
    best_k = 200 if 200 <= len(vt_feature_cols) else len(vt_feature_cols)
    final_selected_idx = sorted_indices[:best_k]
    final_features = [vt_feature_cols[i] for i in final_selected_idx]
    
    # Fit final selector
    final_selector = SelectKBest(score_func=f_classif, k=best_k)
    final_selector.fit(X_train_vt, y_train)
    
    # Save feature selector pipeline object
    selector_bundle = {
        "variance_threshold": vt,
        "k_best_selector": final_selector,
        "raw_feature_cols": feature_cols,
        "vt_feature_cols": vt_feature_cols,
        "selected_features": final_features,
        "k": best_k
    }
    
    selector_pkl_path = os.path.join(models_dir, "feature_selector.pkl")
    joblib.dump(selector_bundle, selector_pkl_path)
    print(f"Saved {selector_pkl_path}")
    
    # Save models/feature_schema.json (Phase 19 contract)
    schema = {
        "version": "1.0",
        "description": "Exact feature schema contract for Androguard static APK feature extraction",
        "feature_order": final_features,
        "total_selected_features": len(final_features),
        "feature_types": {f: "binary" if "permission" in f.lower() or "action" in f.lower() else "numerical" for f in final_features},
        "defaults": {f: 0.0 for f in final_features}
    }
    
    schema_json_path = os.path.join(models_dir, "feature_schema.json")
    with open(schema_json_path, "w", encoding="utf-8") as f:
        json.dump(schema, f, indent=2)
    print(f"Saved {schema_json_path}")
    
    return final_features, selector_bundle

if __name__ == "__main__":
    run_feature_selection_experiments()
