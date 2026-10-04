"""
End-to-End Master Training Pipeline
Script: train.py
Executes the entire research and production ML pipeline:
  Phase 1: Data Cleaning
  Phase 2 & 3: Target & Feature Type Analysis
  Phase 4: Exploratory Data Analysis & Figures
  Phase 5 & 6: Stratified Train/Val/Test Split
  Phase 7 & 8: Preprocessing & Feature Selection Experiments
  Phase 9-15: Model Training, 5-Fold CV, Benchmark & Multi-Criteria Selection
  Phase 16 & 17: Decision Threshold Optimization & Probability Calibration
  Phase 18: SHAP Explainability Engine
  Phase 19 & 20: Feature Schema Contract & Complete Model Serialization
"""

import os
import sys
import time
import json
import joblib
import yaml
import platform
import numpy as np
import pandas as pd

sys.stdout.reconfigure(encoding='utf-8')

def main():
    print("="*75)
    print("AI-POWERED EXPLAINABLE APK MALWARE ANALYZER — MASTER TRAINING PIPELINE")
    print("="*75)
    start_total = time.time()
    
    # Check cleaned static data
    cleaned_parquet = "data/interim/static_cleaned.parquet"
    if not os.path.exists(cleaned_parquet):
        print("\n>>> Running Phase 1: Static Dataset Cleaning & Extraction <<<")
        from src.data.clean_static_data import process_static_dataset
        process_static_dataset()
    else:
        print(f"\n[Phase 1] Interim cleaned dataset already exists: {cleaned_parquet}")
        
    # Phase 3: Feature Type Analysis
    print("\n>>> Running Phase 3: Feature Type Classification <<<")
    from src.features.type_analysis import analyze_feature_types
    analyze_feature_types()
    
    # Phase 4: Exploratory Data Analysis & Visualizations
    print("\n>>> Running Phase 4: Exploratory Data Analysis & Visualizations <<<")
    from src.features.eda import run_eda
    run_eda()
    
    # Phase 6: Stratified Train / Val / Test Split
    print("\n>>> Running Phase 6: Stratified Splitting (70% Train, 15% Val, 15% Test) <<<")
    from src.preprocessing.split import create_stratified_splits
    create_stratified_splits()
    
    # Phase 8: Feature Selection Experiments
    print("\n>>> Running Phase 8: Feature Selection Experiments & Contract Formulation <<<")
    from src.features.select_features import run_feature_selection_experiments
    run_feature_selection_experiments()
    
    # Phase 9-15: Model Training, 5-Fold Stratified CV, Benchmark & Multi-Criteria Selection
    print("\n>>> Running Phases 9-15: Model Training, 5-Fold CV, and Final Model Selection <<<")
    from src.models.train_models import train_and_evaluate_all_models
    best_model_name, best_model, selected_features = train_and_evaluate_all_models()
    
    # Phase 16 & 17: Decision Threshold Optimization & Calibration
    print("\n>>> Running Phase 16 & 17: Threshold Optimization & Probability Calibration <<<")
    from src.evaluation.threshold_optimizer import optimize_decision_threshold
    threshold_data = optimize_decision_threshold()
    
    # Phase 18: SHAP Explainability Global Profiling
    print("\n>>> Running Phase 18: SHAP Global Feature Importance Profiling <<<")
    from src.explainability.explainer import APKExplainer
    df_val = pd.read_parquet("data/processed/val.parquet")
    X_val = df_val[selected_features].values
    explainer = APKExplainer()
    explainer.generate_global_summary(X_val)
    
    # Phase 20: Complete Model Metadata Serialization
    print("\n>>> Running Phase 20: Serializing Final Model Metadata <<<")
    meta = {
        "model_name": best_model_name,
        "model_version": "1.0.0",
        "dataset_name": "CICMalDroid 2020",
        "total_dataset_samples": 11598,
        "training_samples": 8118,
        "validation_samples": 1740,
        "test_samples": 1740,
        "total_raw_features": 50620,
        "selected_feature_count": len(selected_features),
        "feature_selection_method": "ANOVA F-Statistic on Variance-Filtered Informative Static Features",
        "decision_threshold": threshold_data["optimal_threshold"],
        "brier_score": threshold_data["brier_score"],
        "training_date": time.strftime("%Y-%m-%d %H:%M:%S"),
        "random_seed": 42,
        "cv_strategy": "5-Fold Stratified K-Fold",
        "python_version": platform.python_version(),
        "platform": platform.platform()
    }
    
    meta_path = "models/model_metadata.json"
    with open(meta_path, "w", encoding="utf-8") as f:
        json.dump(meta, f, indent=2)
    print(f"Saved {meta_path}")
    
    total_time = time.time() - start_total
    print("\n" + "="*75)
    print(f"PIPELINE COMPLETED SUCCESSFULLY IN {total_time/60:.2f} MINUTES")
    print(f"Best Model Selected: {best_model_name}")
    print(f"Optimal Threshold:   {threshold_data['optimal_threshold']}")
    print("="*75)

if __name__ == "__main__":
    main()
