# Model Comparison & Benchmark Report

## 1. Executive Summary
Nine diverse classifiers spanning baseline, linear, bagging, and boosting architectures were evaluated on the CICMalDroid 2020 dataset.
Models were evaluated under 5-fold Stratified Cross-Validation on training data and benchmarked on the validation split.

## 2. Validation Split Benchmark Table

| Model | Accuracy | Precision | Recall | F1 | ROC-AUC | PR-AUC | FPR | FNR | Train Time (s) | Inference Latency (ms) |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **Dummy (Stratified)** | 0.7305 | 0.8430 | 0.8367 | 0.8399 | 0.4943 | 0.8433 | 0.8481 | 0.1633 | 0.0s | 0.0ms |
| **Logistic Regression** | 0.9511 | 0.9964 | 0.9456 | 0.9703 | 0.9948 | 0.9990 | 0.0185 | 0.0544 | 0.127s | 0.002ms |
| **Decision Tree** | 0.9615 | 0.9944 | 0.9599 | 0.9768 | 0.9814 | 0.9937 | 0.0296 | 0.0401 | 0.092s | 0.0ms |
| **Random Forest** | 0.9678 | 0.9958 | 0.9660 | 0.9807 | 0.9968 | 0.9994 | 0.0222 | 0.0340 | 0.247s | 0.023ms |
| **Extra Trees** | 0.9822 | 0.9911 | 0.9878 | 0.9894 | 0.9967 | 0.9993 | 0.0481 | 0.0122 | 0.189s | 0.023ms |
| **XGBoost** | 0.9730 | 0.9979 | 0.9701 | 0.9838 | 0.9978 | 0.9995 | 0.0111 | 0.0299 | 0.369s | 0.004ms |
| **LightGBM** | 0.9747 | 0.9979 | 0.9721 | 0.9848 | 0.9980 | 0.9996 | 0.0111 | 0.0279 | 0.21s | 0.003ms |
| **CatBoost** | 0.9718 | 0.9986 | 0.9680 | 0.9831 | 0.9972 | 0.9994 | 0.0074 | 0.0320 | 0.952s | 0.0ms |
| **HistGradientBoosting** | 0.9753 | 0.9986 | 0.9721 | 0.9852 | 0.9980 | 0.9996 | 0.0074 | 0.0279 | 3.062s | 0.003ms |

## 3. 5-Fold Stratified Cross-Validation Summary (Training Split)

| Model | Mean Acc (+/- Std) | Mean Recall (+/- Std) | Mean F1 (+/- Std) | Mean ROC-AUC (+/- Std) |
| :--- | :--- | :--- | :--- | :--- |
| **Dummy (Stratified)** | 0.7295 (0.0046) | 0.8362 (0.0027) | 0.8394 (0.0028) | 0.4914 (0.0085) |
| **Logistic Regression** | 0.9448 (0.0090) | 0.9510 (0.0178) | 0.9667 (0.0057) | 0.9855 (0.0062) |
| **Decision Tree** | 0.9478 (0.0062) | 0.9465 (0.0063) | 0.9684 (0.0038) | 0.9736 (0.0037) |
| **Random Forest** | 0.9592 (0.0029) | 0.9612 (0.0045) | 0.9755 (0.0018) | 0.9942 (0.0010) |
| **Extra Trees** | 0.9739 (0.0036) | 0.9883 (0.0034) | 0.9846 (0.0021) | 0.9950 (0.0008) |
| **XGBoost** | 0.9653 (0.0031) | 0.9637 (0.0040) | 0.9791 (0.0019) | 0.9966 (0.0007) |
| **LightGBM** | 0.9656 (0.0034) | 0.9646 (0.0041) | 0.9794 (0.0021) | 0.9966 (0.0005) |
| **CatBoost** | 0.9637 (0.0040) | 0.9625 (0.0051) | 0.9781 (0.0024) | 0.9962 (0.0009) |
| **HistGradientBoosting** | 0.9658 (0.0030) | 0.9646 (0.0035) | 0.9794 (0.0018) | 0.9967 (0.0005) |

