# Untouched Test Split Evaluation Report

## 1. Evaluation Protocol
In accordance with scientific best practices against data leakage, the test split (15% of the dataset, 1,740 samples) was strictly held out and evaluated only once after all model selection, tuning, and threshold calibration were finalized.

## 2. Test Set Performance

- **Test Set Size**: 1,740 samples
- **True Benign Count**: 269
- **True Malicious Count**: 1,471
- **Decision Threshold Applied**: `0.50`

| Metric | Test Score |
| :--- | :--- |
| **Accuracy** | **97.59%** |
| **Precision** | **98.64%** |
| **Recall (Malware Detection Rate)** | **98.50%** |
| **F1-Score** | **0.9857** |
| **Balanced Accuracy** | **95.53%** |
| **ROC-AUC** | **0.9958** |
| **PR-AUC** | **0.9991** |
| **False Negative Rate (Missed)** | **1.50%** (22 samples) |
| **False Positive Rate (Alarms)** | **7.43%** (20 samples) |
| **Specificity** | **92.57%** |

## 3. Detailed Confusion Breakdown

- **True Negatives (Correct Benign)**: 249
- **False Positives (Benign flagged as Malware)**: 20
- **False Negatives (Malware flagged as Benign)**: 22
- **True Positives (Correct Malware)**: 1,449
