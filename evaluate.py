"""
Standalone Test Evaluation Script: evaluate.py
Evaluates the final selected model ONCE on the completely untouched held-out test split.
Generates test metrics report: reports/test_set_evaluation.md and confusion matrix plot.
"""

import os
import sys
import json
import joblib
import pandas as pd
import numpy as np
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
import seaborn as sns

from sklearn.metrics import (
    accuracy_score, precision_score, recall_score, f1_score,
    roc_auc_score, average_precision_score, confusion_matrix,
    balanced_accuracy_score, classification_report
)

sys.stdout.reconfigure(encoding='utf-8')

def evaluate_on_test_split(
    model_path="models/best_model.pkl",
    selector_path="models/feature_selector.pkl",
    threshold_path="models/decision_threshold.json",
    test_parquet="data/processed/test.parquet",
    output_report="reports/test_set_evaluation.md",
    output_cm_plot="reports/figures/test_confusion_matrix.png"
):
    print("="*70)
    print("FINAL EVALUATION ON UNTOUCHED HELD-OUT TEST SPLIT (15%)")
    print("="*70)
    
    if not os.path.exists(model_path) or not os.path.exists(test_parquet):
        raise FileNotFoundError("Model or test split not found. Run train.py first.")
        
    model = joblib.load(model_path)
    bundle = joblib.load(selector_path)
    selected_features = bundle["selected_features"]
    
    # Load threshold
    threshold = 0.50
    if os.path.exists(threshold_path):
        with open(threshold_path, "r", encoding="utf-8") as f:
            th_data = json.load(f)
            threshold = th_data.get("optimal_threshold", 0.50)
            
    df_test = pd.read_parquet(test_parquet)
    X_test = df_test[selected_features].values
    y_test = df_test["label_binary"].values
    
    # Predict probabilities
    if hasattr(model, "predict_proba"):
        probs = model.predict_proba(X_test)[:, 1]
    elif hasattr(model, "decision_function"):
        raw_scores = model.decision_function(X_test)
        probs = 1.0 / (1.0 + np.exp(-raw_scores))
    else:
        probs = model.predict(X_test).astype(float)
        
    # Decision threshold
    preds = (probs >= threshold).astype(int)
    
    cm = confusion_matrix(y_test, preds)
    tn, fp, fn, tp = cm.ravel()
    
    acc = accuracy_score(y_test, preds)
    prec = precision_score(y_test, preds, zero_division=0)
    rec = recall_score(y_test, preds, zero_division=0)
    f1 = f1_score(y_test, preds, zero_division=0)
    bal_acc = balanced_accuracy_score(y_test, preds)
    
    fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0
    fnr = fn / (fn + tp) if (fn + tp) > 0 else 0.0
    specificity = tn / (tn + fp) if (tn + fp) > 0 else 0.0
    
    try:
        roc_auc = roc_auc_score(y_test, probs)
    except Exception:
        roc_auc = 0.5
        
    try:
        pr_auc = average_precision_score(y_test, probs)
    except Exception:
        pr_auc = 0.0
        
    print("\n--- Held-Out Test Set Metrics ---")
    print(f"Total Test Samples:     {len(y_test):,}")
    print(f"Decision Threshold:     {threshold:.2f}")
    print(f"Accuracy:               {acc*100:.2f}%")
    print(f"Precision:              {prec*100:.2f}%")
    print(f"Recall (Malware Rate):  {rec*100:.2f}%")
    print(f"F1-Score:               {f1:.4f}")
    print(f"Balanced Accuracy:      {bal_acc*100:.2f}%")
    print(f"ROC-AUC:                {roc_auc:.4f}")
    print(f"PR-AUC:                 {pr_auc:.4f}")
    print(f"False Negative Rate:    {fnr*100:.2f}% ({fn:,} missed malware)")
    print(f"False Positive Rate:    {fpr*100:.2f}% ({fp:,} false alarms)")
    print(f"Specificity:            {specificity*100:.2f}%")
    
    # Save Confusion Matrix Plot
    os.makedirs(os.path.dirname(output_cm_plot), exist_ok=True)
    plt.figure(figsize=(6, 5))
    sns.heatmap(
        cm, annot=True, fmt="d", cmap="Blues",
        xticklabels=["BENIGN", "MALICIOUS"],
        yticklabels=["BENIGN", "MALICIOUS"],
        cbar=False, annot_kws={"size": 13, "weight": "bold"}
    )
    plt.xlabel("Predicted Label", fontsize=11, fontweight="bold")
    plt.ylabel("True Ground-Truth Label", fontsize=11, fontweight="bold")
    plt.title(f"Test Confusion Matrix (Threshold = {threshold:.2f})", fontsize=12, fontweight="bold")
    plt.tight_layout()
    plt.savefig(output_cm_plot, dpi=300)
    plt.close()
    print(f"\nSaved confusion matrix plot: {output_cm_plot}")
    
    # Save test report
    with open(output_report, "w", encoding="utf-8") as f:
        f.write("# Untouched Test Split Evaluation Report\n\n")
        f.write("## 1. Evaluation Protocol\n")
        f.write("In accordance with scientific best practices against data leakage, the test split (15% of the dataset, 1,740 samples) ")
        f.write("was strictly held out and evaluated only once after all model selection, tuning, and threshold calibration were finalized.\n\n")
        
        f.write("## 2. Test Set Performance\n\n")
        f.write(f"- **Test Set Size**: {len(y_test):,} samples\n")
        f.write(f"- **True Benign Count**: {tn + fp:,}\n")
        f.write(f"- **True Malicious Count**: {tp + fn:,}\n")
        f.write(f"- **Decision Threshold Applied**: `{threshold:.2f}`\n\n")
        
        f.write("| Metric | Test Score |\n")
        f.write("| :--- | :--- |\n")
        f.write(f"| **Accuracy** | **{acc*100:.2f}%** |\n")
        f.write(f"| **Precision** | **{prec*100:.2f}%** |\n")
        f.write(f"| **Recall (Malware Detection Rate)** | **{rec*100:.2f}%** |\n")
        f.write(f"| **F1-Score** | **{f1:.4f}** |\n")
        f.write(f"| **Balanced Accuracy** | **{bal_acc*100:.2f}%** |\n")
        f.write(f"| **ROC-AUC** | **{roc_auc:.4f}** |\n")
        f.write(f"| **PR-AUC** | **{pr_auc:.4f}** |\n")
        f.write(f"| **False Negative Rate (Missed)** | **{fnr*100:.2f}%** ({fn:,} samples) |\n")
        f.write(f"| **False Positive Rate (Alarms)** | **{fpr*100:.2f}%** ({fp:,} samples) |\n")
        f.write(f"| **Specificity** | **{specificity*100:.2f}%** |\n\n")
        
        f.write("## 3. Detailed Confusion Breakdown\n\n")
        f.write(f"- **True Negatives (Correct Benign)**: {tn:,}\n")
        f.write(f"- **False Positives (Benign flagged as Malware)**: {fp:,}\n")
        f.write(f"- **False Negatives (Malware flagged as Benign)**: {fn:,}\n")
        f.write(f"- **True Positives (Correct Malware)**: {tp:,}\n")
        
    print(f"Saved test evaluation report: {output_report}")

if __name__ == "__main__":
    evaluate_on_test_split()
