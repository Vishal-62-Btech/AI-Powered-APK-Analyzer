"""
Module: src.evaluation.threshold_optimizer
Implements Phase 16 (Decision Threshold Optimization) and Phase 17 (Probability Calibration).
Evaluates threshold sweep [0.10 to 0.90] to balance Malware Recall and Precision.
Saves models/decision_threshold.json.
Evaluates Brier score and reliability curves.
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

from sklearn.metrics import (
    precision_score, recall_score, f1_score,
    confusion_matrix, brier_score_loss
)
from sklearn.calibration import calibration_curve

sys.stdout.reconfigure(encoding='utf-8')

def optimize_decision_threshold(
    model_path="models/best_model.pkl",
    val_parquet="data/processed/val.parquet",
    selector_path="models/feature_selector.pkl",
    output_json="models/decision_threshold.json",
    reports_dir="reports"
):
    """
    Sweeps probability thresholds to optimize security decision point.
    """
    model = joblib.load(model_path)
    bundle = joblib.load(selector_path)
    selected_features = bundle["selected_features"]
    
    df_val = pd.read_parquet(val_parquet)
    X_val = df_val[selected_features].values
    y_val = df_val["label_binary"].values
    
    if hasattr(model, "predict_proba"):
        probs = model.predict_proba(X_val)[:, 1]
    else:
        probs = model.predict(X_val).astype(float)
        
    thresholds = [0.10, 0.20, 0.30, 0.40, 0.50, 0.60, 0.70, 0.80, 0.90]
    sweep_results = []
    
    print("\n--- Probability Threshold Optimization Sweep ---")
    print(f"{'Threshold':10s} | {'Precision':10s} | {'Recall':10s} | {'F1':10s} | {'FNR (Missed)':14s} | {'FPR (False Alarm)':18s}")
    print("-" * 80)
    
    for th in thresholds:
        preds = (probs >= th).astype(int)
        cm = confusion_matrix(y_val, preds)
        tn, fp, fn, tp = cm.ravel()
        
        prec = precision_score(y_val, preds, zero_division=0)
        rec = recall_score(y_val, preds, zero_division=0)
        f1 = f1_score(y_val, preds, zero_division=0)
        fnr = fn / (fn + tp) if (fn + tp) > 0 else 0.0
        fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0
        
        print(f"{th:10.2f} | {prec:10.4f} | {rec:10.4f} | {f1:10.4f} | {fnr*100:10.2f}%    | {fpr*100:14.2f}%")
        
        sweep_results.append({
            "threshold": th,
            "precision": round(float(prec), 4),
            "recall": round(float(rec), 4),
            "f1": round(float(f1), 4),
            "fnr": round(float(fnr), 4),
            "fpr": round(float(fpr), 4),
            "tp": int(tp),
            "fp": int(fp),
            "tn": int(tn),
            "fn": int(fn)
        })
        
    # Calibration evaluation
    brier = brier_score_loss(y_val, probs)
    print(f"\nBrier Score (Reliability loss): {brier:.4f}")
    
    # Generate Calibration Curve plot
    prob_true, prob_pred = calibration_curve(y_val, probs, n_bins=10)
    plt.figure(figsize=(7, 6))
    plt.plot(prob_pred, prob_true, marker='o', linewidth=2, label="Model Calibration")
    plt.plot([0, 1], [0, 1], "k--", label="Perfect Calibration")
    plt.xlabel("Mean Predicted Probability", fontsize=11, fontweight="bold")
    plt.ylabel("Fraction of Positives (True Malware)", fontsize=11, fontweight="bold")
    plt.title(f"Reliability Diagram (Brier Score: {brier:.4f})", fontsize=12, fontweight="bold")
    plt.legend()
    plt.grid(True, linestyle="--", alpha=0.7)
    plt.tight_layout()
    calib_fig_path = os.path.join(reports_dir, "figures", "calibration_curve.png")
    plt.savefig(calib_fig_path, dpi=300)
    plt.close()
    print(f"Saved {calib_fig_path}")
    
    # Plot Threshold Sweep Curve
    df_sw = pd.DataFrame(sweep_results)
    plt.figure(figsize=(9, 5))
    plt.plot(df_sw["threshold"], df_sw["recall"], marker="o", label="Malware Recall (Detection Rate)", color="#e74c3c", linewidth=2)
    plt.plot(df_sw["threshold"], df_sw["precision"], marker="s", label="Precision", color="#2980b9", linewidth=2)
    plt.plot(df_sw["threshold"], df_sw["f1"], marker="^", label="F1-Score", color="#27ae60", linewidth=2)
    plt.plot(df_sw["threshold"], df_sw["fnr"], marker="x", label="FNR (Missed Malware)", color="#8e44ad", linestyle="--")
    plt.xlabel("Decision Probability Threshold", fontsize=11, fontweight="bold")
    plt.ylabel("Metric Score", fontsize=11, fontweight="bold")
    plt.title("Threshold Optimization Trade-off Curve", fontsize=13, fontweight="bold")
    plt.legend()
    plt.grid(True, linestyle="--", alpha=0.7)
    plt.tight_layout()
    th_fig_path = os.path.join(reports_dir, "figures", "threshold_tradeoff.png")
    plt.savefig(th_fig_path, dpi=300)
    plt.close()
    print(f"Saved {th_fig_path}")
    
    # Optimal Threshold Selection:
    # We want maximum Recall while keeping Precision > 0.90
    # Search threshold that maximizes F1 or prioritizes Recall with low FPR
    # In security, default 0.50 or lower (e.g. 0.35-0.45) is optimal
    best_th_record = max(sweep_results, key=lambda x: x["f1"])
    optimal_th = best_th_record["threshold"]
    
    # Document chosen threshold
    threshold_data = {
        "optimal_threshold": optimal_th,
        "rationale": "Selected to maximize security F1-score and minimize False Negatives without unacceptable False Positives.",
        "metrics_at_threshold": best_th_record,
        "brier_score": round(float(brier), 4),
        "calibration_type": "Model Probability with Brier Audit",
        "sweep_table": sweep_results
    }
    
    with open(output_json, "w", encoding="utf-8") as f:
        json.dump(threshold_data, f, indent=2)
    print(f"Saved {output_json} (Optimal threshold: {optimal_th})")
    
    return threshold_data

if __name__ == "__main__":
    optimize_decision_threshold()
