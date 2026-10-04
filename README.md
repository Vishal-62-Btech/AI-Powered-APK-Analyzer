# APKDefender — AI-Powered Android APK Security & Malware Analysis

> **Know Before You Install.**

APKDefender is a production-grade, research-grade Machine Learning pipeline and web application for Android APK malware detection, permission risk analysis, and explainability built on the **CICMalDroid 2020** benchmark dataset (University of New Brunswick, Canadian Institute for Cybersecurity).

The system accepts real Android APK files via a web dashboard, extracts static features using **Androguard**, and analyzes them using the winning **Extra Trees** classifier. It produces a calibrated 3-tier security verdict (**LOW CONCERN**, **NEEDS CAUTION**, **HIGH RISK**), malware likelihood percentage, decision threshold analysis, local SHAP feature explanations, and downloadable security reports.

---

## 1. Quick Start: Launch the Web Dashboard

To start the interactive APK analysis web server:

```powershell
cd d:\project
python app.py
```

Then open your browser at:
👉 **`http://127.0.0.1:8000`**

### Features of the Web Interface:
- **Drag-and-Drop APK Upload**: Upload any Android `.apk` file directly.
- **Instant Decompilation**: Androguard extracts `AndroidManifest.xml` metadata, declared permissions, components, and intent filters.
- **Security Verdict**: Prominent **SAFE (BENIGN)** or **MALICIOUS** status banner.
- **Calibrated Risk Score**: Estimated probability of malware shown as a percentage.
- **Explainable AI (SHAP)**: Top positive malware contributors showing exact numerical risk impacts.
- **APK Metadata Audit**: Package name, SDK versions, activities, services, receivers, and sensitive permissions flagged automatically.

---

## 2. Project Architecture

```
ai-apk-malware-analyzer/
├── app.py                   # FastAPI web application (UI + /api/analyze endpoint)
├── templates/
│   └── index.html           # Modern interactive web dashboard
├── data/
│   ├── raw/                 # Original CICMalDroid 2020 CSV files
│   ├── interim/             # Cleaned, deduplicated parquet files
│   └── processed/           # Stratified Train (70%), Val (15%), Test (15%) splits
├── notebooks/
│   ├── 01_dataset_inspection.ipynb
│   ├── 02_eda.ipynb
│   ├── 03_feature_selection.ipynb
│   ├── 04_model_comparison.ipynb
│   └── 05_final_model.ipynb
├── src/
│   ├── data/                # Inspection, cleaning, and sanitization
│   ├── preprocessing/       # Leakage-safe splitting and transformation
│   ├── features/            # Feature type analysis, ANOVA ranking, Androguard extractor
│   ├── models/              # Baseline and ensemble training, tuning
│   ├── evaluation/          # Cross-validation, threshold tuning, calibration
│   ├── explainability/      # SHAP explainer and narrative risk factor generation
│   └── inference/           # Independent production inference engine (analyze_features)
├── models/
│   ├── best_model.pkl       # Serialized winning classifier (Extra Trees)
│   ├── feature_selector.pkl # Fitted variance + ANOVA feature selector
│   ├── feature_schema.json  # Formal feature contract for Androguard compatibility
│   ├── decision_threshold.json
│   └── model_metadata.json  # Comprehensive training provenance
├── reports/
│   ├── figures/             # High-resolution plots (ROC, PR, SHAP, distributions)
│   ├── dataset_inspection_report.md
│   ├── data_cleaning_report.md
│   ├── eda_report.md
│   ├── feature_selection_report.md
│   ├── model_comparison.md
│   ├── final_model_selection.md
│   └── test_set_evaluation.md
├── tests/                   # Automated pytest test suite
├── configs/                 # YAML configuration files
├── train.py                 # Single-command end-to-end training pipeline
├── evaluate.py              # Standalone evaluation on held-out test split
├── predict.py               # CLI inference utility
├── requirements.txt         # Pinned dependencies
└── README.md
```

---

## 3. Dataset Overview (CICMalDroid 2020)

The dataset contains **11,598 Android applications** spanning five distinct categories:

| Class Code | Category | Samples | % Total | Binary Target |
| :---: | :--- | :---: | :---: | :---: |
| **1** | Adware | 1,253 | 10.80% | **MALICIOUS (1)** |
| **2** | Banking Malware | 2,100 | 18.11% | **MALICIOUS (1)** |
| **3** | SMS Malware | 3,904 | 33.66% | **MALICIOUS (1)** |
| **4** | Riskware | 2,546 | 21.95% | **MALICIOUS (1)** |
| **5** | Benign | 1,795 | 15.48% | **BENIGN (0)** |
| **Total** | | **11,598** | **100.0%** | **9,803 Malicious (84.52%) vs. 1,795 Benign (15.48%)** |

---

## 4. Model Benchmarking & Performance

Under 5-Fold Stratified Cross-Validation on the training split, 9 architectures were evaluated:

| Model Architecture | 5-Fold CV F1 (+/- Std) | 5-Fold CV Recall (+/- Std) | 5-Fold CV ROC-AUC | Val Accuracy | Val Malware Recall | Val FNR (Missed) | Inference Latency |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **Dummy (Stratified)** | 0.8394 (0.0028) | 0.8362 (0.0027) | 0.4914 | 73.05% | 83.67% | 16.33% | 0.00 ms |
| **Logistic Regression** | 0.9667 (0.0057) | 0.9510 (0.0178) | 0.9855 | 95.11% | 94.56% | 5.44% | 0.00 ms |
| **Decision Tree** | 0.9684 (0.0038) | 0.9465 (0.0063) | 0.9736 | 96.15% | 95.99% | 4.01% | 0.00 ms |
| **Random Forest** | 0.9755 (0.0018) | 0.9612 (0.0045) | 0.9942 | 96.78% | 96.60% | 3.40% | 0.03 ms |
| **Extra Trees (Winner)** | **0.9846 (0.0021)** | **0.9883 (0.0034)** | **0.9950** | **98.22%** | **98.78%** | **1.22%** | **0.04 ms** |
| **XGBoost** | 0.9791 (0.0019) | 0.9637 (0.0040) | 0.9966 | 97.30% | 97.01% | 2.99% | 0.00 ms |
| **LightGBM** | 0.9794 (0.0021) | 0.9646 (0.0041) | 0.9966 | 97.47% | 97.21% | 2.79% | 0.00 ms |
| **CatBoost** | 0.9781 (0.0024) | 0.9625 (0.0051) | 0.9962 | 97.18% | 96.80% | 3.20% | 0.00 ms |
| **HistGradientBoosting**| 0.9794 (0.0018) | 0.9646 (0.0035) | 0.9967 | 97.53% | 97.21% | 2.79% | 0.01 ms |

### Untouched Held-Out Test Set Performance (1,740 APKs):
- **Accuracy**: **97.59%**
- **Precision**: **98.64%**
- **Malware Recall**: **98.50%**
- **F1-Score**: **0.9857**
- **False Negative Rate**: **1.50%** (only 22 missed out of 1,471 malware APKs)

---

## 5. Running the Pipeline Commands

```powershell
# 1. Run Web UI
python app.py

# 2. Run All Unit Tests
python -m pytest tests/ -v

# 3. Run Demo CLI Inference
python predict.py --demo

# 4. Run Test Set Evaluation
python evaluate.py

# 5. Full End-to-End Retraining
python train.py
```
