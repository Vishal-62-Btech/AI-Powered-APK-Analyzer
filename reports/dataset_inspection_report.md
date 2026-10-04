# CICMalDroid 2020 Dataset Inspection Report

## 1. Overview
This report provides a formal inspection of all data files available for the **AI-Powered Explainable APK Malware Analyzer**.
The dataset is the research-standard **CICMalDroid 2020** (Canadian Institute for Cybersecurity, University of New Brunswick).

## 2. Dataset Files Audit

| Filename | Size (MB) | Rows | Columns | Target Column Present | Description |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `syscall_unique.csv` | 0.0 MB | 138 | 1 | Aligned by Row | List of 139 unique Linux system calls recorded during dynamic profiling. |
| `feature_vectors_syscalls_frequency_5_Cat.csv` | 13.95 MB | 11,598 | 140 | Yes (`Class`) | Dynamic system-call frequency feature vectors with multi-class ground truth labels (139 syscalls + Class). |
| `feature_vectors_syscallsbinders_frequency_5_Cat.csv` | 11.16 MB | 11,598 | 471 | Yes (`Class`) | Comprehensive dynamic feature vectors (139 system calls + IPC binder calls and behavioral metrics + Class). |
| `feature_vectors_static.csv` | 568.22 MB | 11,598 | 50,621 | Aligned by Row | Static APK feature vectors extracted from APK structure, manifest, and bytecode (permissions, intents, actions, metadata, Dalvik calls). |

## 3. Class and Label Analysis

CICMalDroid 2020 contains 5 multi-class categories. For binary APK malware detection, Class 5 is mapped to **BENIGN (0)**, while Classes 1, 2, 3, and 4 are mapped to **MALICIOUS (1)**.

| Class Code | Malware Category | Binary Label | Sample Count | Percentage |
| :--- | :--- | :--- | :--- | :--- |
| 1 | Adware | MALICIOUS (1) | 1,253 | 10.8% |
| 2 | Banking Malware | MALICIOUS (1) | 2,100 | 18.11% |
| 3 | SMS Malware | MALICIOUS (1) | 3,904 | 33.66% |
| 4 | Riskware | MALICIOUS (1) | 2,546 | 21.95% |
| 5 | Benign | BENIGN (0) | 1,795 | 15.48% |

- **Total Samples**: 11,598
- **Total Malicious**: 9,803 (84.52%)
- **Total Benign**: 1,795 (15.48%)
- **Class Imbalance Ratio (Malicious : Benign)**: 5.46:1

## 4. File Structure & Alignment Findings

1. **Sample Alignment**: All feature files (`feature_vectors_static.csv`, `feature_vectors_syscallsbinders_frequency_5_Cat.csv`, and `feature_vectors_syscalls_frequency_5_Cat.csv`) contain exactly 11,598 rows aligned in identical sample order.
2. **Static vs. Dynamic Features**:
   - `feature_vectors_static.csv` provides 50,620 static features spanning permissions, intent filters, activity names, services, receivers, providers, and Dalvik opcode/API invocations.
   - Dynamic features (`feature_vectors_syscallsbinders_frequency_5_Cat.csv`) profile runtime behavior via 139 system calls and 331 binder transactions/behavioral flags.
3. **Production Alignment with Androguard**:
   - The target production backend will receive real Android APK files and execute **Androguard**.
   - Androguard performs static analysis on the APK package without executing it in a dynamic sandbox. Therefore, the production model feature contract directly maps to static APK features.
4. **Data Quality Audit**:
   - Dynamic dataset missing values: 0 (0.0%).
   - Dynamic dataset identical duplicates: 72 rows (0.62%).
   - Static dataset: Sparse representation where empty entries represent feature absence (0.0). Over 18,953 columns have zero variance across all samples.
