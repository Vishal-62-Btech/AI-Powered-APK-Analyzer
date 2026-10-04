# Final Model Selection Report

## 1. Decision Rationale & Selected Architecture

The winning architecture selected for deployment is **`Extra Trees`**.

The selection followed a principled multi-criteria security framework:
1. **Malware Recall & Low False Negative Rate (FNR) [40%]**: Missing an active malware infection carries critical security consequences.
2. **F1-Score & Precision [30%]**: Avoiding excessive false alarms on benign applications.
3. **ROC-AUC & PR-AUC [15%]**: Robust discriminatory capability across varying probability cutoffs.
4. **Generalization Across 5-Fold Stratified Cross-Validation**: Low fold variance confirming absence of overfitting.
5. **Inference Latency & Production Practicality**: Fast sub-second execution suitable for integration with Androguard APK analysis.

## 2. Performance Summary of the Winner

- **Accuracy**: 98.22%
- **Precision**: 99.11%
- **Recall (Malware Detection Rate)**: 98.78%
- **F1-Score**: 0.9894
- **False Negative Rate (Missed Malware)**: 1.22%
- **False Positive Rate**: 4.81%
- **ROC-AUC**: 0.9967
- **PR-AUC**: 0.9993
- **Inference Speed**: 0.02 ms per APK

