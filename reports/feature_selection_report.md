# Feature Selection Experiments Report

## 1. Methodology
Feature selection was conducted strictly on the training set (70% split) to eliminate data leakage.
1. **Stage 1 (Variance Filter)**: Removed quasi-constant features with variance $< 0.001$.
2. **Stage 2 (Supervised Ranking)**: Ranked candidate features using ANOVA F-value statistical association with the binary malware target.
3. **Stage 3 (Capacity Sweep)**: Evaluated candidate subset sizes $k \in [50, 100, 200, 500, 1000]$ and all filtered features on validation data.

## 2. Experimental Results

| Selected Features ($k$) | Validation F1 | Validation Recall | Validation ROC-AUC |
| :--- | :--- | :--- | :--- |
| 50 | 0.9888 | 0.9898 | 0.9966 |
| 100 | 0.9902 | 0.9932 | 0.9958 |
| 200 | 0.9912 | 0.9939 | 0.9979 |
| 500 | 0.9922 | 0.9939 | 0.9983 |
| 1,000 | 0.9929 | 0.9932 | 0.9983 |
| 2,482 | 0.9915 | 0.9925 | 0.9981 |

