# Exploratory Data Analysis (EDA) Report

## 1. Executive Summary
Exploratory analysis was conducted on the static feature representation of 11,598 Android applications from the research-grade **CICMalDroid 2020** benchmark. The objective was to uncover defining static indicators separating benign Android applications from malicious families.

## 2. Target Variable & Imbalance

- **Benign Samples (0)**: 1,795 (15.48%)
- **Malicious Samples (1)**: 9,803 (84.52%)
- **Breakdown by Malware Family**:
  - `Adware`: 1,253 samples (10.80%)
  - `Banking`: 2,100 samples (18.11%)
  - `SMS Malware`: 3,904 samples (33.66%)
  - `Riskware`: 2,546 samples (21.95%)
  - `Benign`: 1,795 samples (15.48%)
- **Class Imbalance Ratio**: ~5.46:1 Malicious to Benign.
  *Significance*: While malware is the majority class in this benchmark, false negatives (missed malware) in production carry catastrophic security consequences. However, false positives (flagging legitimate apps as malware) ruin user trust. Thus, evaluation must focus on Precision-Recall curves, F1-score, and cost-sensitive threshold tuning.

## 3. Key Findings: Malware Signatures

### A. Permission Disparities
Malicious applications disproportionately request sensitive hardware and telephony permissions:
- **`MANAGE_ACCOUNTS`**: Present in **66.4%** of malware vs. **6.5%** of benign apps (Disparity: +60.0%).
- **`KILL_BACKGROUND_PROCESSES`**: Present in **53.3%** of malware vs. **5.8%** of benign apps (Disparity: +47.5%).
- **`CHANGE_WIFI_MULTICAST_STATE`**: Present in **43.1%** of malware vs. **3.3%** of benign apps (Disparity: +39.8%).
- **`READ_PHONE_STATE`**: Present in **90.2%** of malware vs. **55.0%** of benign apps (Disparity: +35.2%).
- **`MOUNT_UNMOUNT_FILESYSTEMS`**: Present in **36.6%** of malware vs. **6.7%** of benign apps (Disparity: +29.9%).
- **`WRITE_CONTACTS`**: Present in **29.6%** of malware vs. **9.7%** of benign apps (Disparity: +19.9%).
- **`SYSTEM_ALERT_WINDOW`**: Present in **22.2%** of malware vs. **3.0%** of benign apps (Disparity: +19.2%).
- **`WRITE_APN_SETTINGS`**: Present in **25.0%** of malware vs. **6.5%** of benign apps (Disparity: +18.5%).

Notable patterns:
- `SEND_SMS`, `RECEIVE_SMS`, and `READ_SMS` are almost exclusively requested by SMS malware and Banking trojans to intercept two-factor authentication codes and trigger unauthorized premium subscriptions.
- `READ_PHONE_STATE` is requested by over 87% of malware to harvest hardware identifiers (IMEI, IMSI, device serial) for botnet registration.

### B. Intent Actions & Boot Persistence
- `BOOT_COMPLETED` (+42.3% disparity) is ubiquitous among trojans and ransomware to ensure automatic background execution immediately when the Android device boots.
- `PACKAGE_ADDED` and `PACKAGE_REPLACED` are used by aggressive adware and dropper Trojans to monitor newly installed software and inject ads.

## 4. Figures and Artifacts

- `reports/figures/class_distribution.png`: Multi-class and binary class distribution.
- `reports/figures/top_malware_permissions.png`: Comparative bar chart of high-disparity permissions.
- `reports/figures/top_malware_intents.png`: Intent actions associated with malware persistence.
- `reports/figures/feature_correlations.png`: Heatmap of pairwise correlations among high-impact features and the binary target.
