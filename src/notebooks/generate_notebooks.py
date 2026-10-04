"""
Module: src.notebooks.generate_notebooks
Generates research and presentation-quality Jupyter Notebooks for Phases 0 to 25.
Creates:
  notebooks/01_dataset_inspection.ipynb
  notebooks/02_eda.ipynb
  notebooks/03_feature_selection.ipynb
  notebooks/04_model_comparison.ipynb
  notebooks/05_final_model.ipynb
"""

import os
import nbformat as nbf

os.makedirs("notebooks", exist_ok=True)

def create_notebook_01():
    nb = nbf.v4.new_notebook()
    nb.cells = [
        nbf.v4.new_markdown_cell("# 01 - CICMalDroid 2020 Dataset Inspection & Schema Audit\n\nThis notebook inspects the raw dataset files, audits schemas, rows, columns, and analyzes the multi-class ground truth target."),
        nbf.v4.new_code_cell("""import os
import json
import pandas as pd

# Load dataset schema
with open('../reports/dataset_schema.json', 'r') as f:
    schema = json.load(f)
print("Dataset Name:", schema['dataset_name'])
print("Total Samples:", schema['total_samples'])
print("Class Mapping:", json.dumps(schema['class_mapping'], indent=2))
"""),
        nbf.v4.new_code_cell("""# Inspect Dynamic File
df_dyn = pd.read_parquet('../data/interim/dynamic_cleaned.parquet')
print("Dynamic Dataset Shape:", df_dyn.shape)
print("Class Distribution:")
print(df_dyn['label_original'].value_counts().sort_index())
print("\\nBinary Target Distribution (0=Benign, 1=Malicious):")
print(df_dyn['label_binary'].value_counts())
"""),
        nbf.v4.new_code_cell("""# Display Dataset Inspection Report
with open('../reports/dataset_inspection_report.md', 'r', encoding='utf-8') as f:
    print(f.read()[:1500])
""")
    ]
    with open("notebooks/01_dataset_inspection.ipynb", "w", encoding="utf-8") as f:
        nbf.write(nb, f)
    print("Created notebooks/01_dataset_inspection.ipynb")

def create_notebook_02():
    nb = nbf.v4.new_notebook()
    nb.cells = [
        nbf.v4.new_markdown_cell("# 02 - Exploratory Data Analysis (EDA) & Malware Signatures\n\nAnalyzes class distribution, top permissions, intent actions, and correlation patterns."),
        nbf.v4.new_code_cell("""import pandas as pd
import matplotlib.pyplot as plt
import matplotlib.image as mpimg

# Display Class Distribution Plot
img1 = mpimg.imread('../reports/figures/class_distribution.png')
plt.figure(figsize=(14, 6))
plt.imshow(img1)
plt.axis('off')
plt.show()
"""),
        nbf.v4.new_code_cell("""# Display Top Malware Permissions
img2 = mpimg.imread('../reports/figures/top_malware_permissions.png')
plt.figure(figsize=(12, 6))
plt.imshow(img2)
plt.axis('off')
plt.show()
"""),
        nbf.v4.new_code_cell("""# Display Top Malware Intent Actions
img3 = mpimg.imread('../reports/figures/top_malware_intents.png')
plt.figure(figsize=(12, 6))
plt.imshow(img3)
plt.axis('off')
plt.show()
"""),
        nbf.v4.new_code_cell("""# Display Feature Correlations
img4 = mpimg.imread('../reports/figures/feature_correlations.png')
plt.figure(figsize=(10, 8))
plt.imshow(img4)
plt.axis('off')
plt.show()
""")
    ]
    with open("notebooks/02_eda.ipynb", "w", encoding="utf-8") as f:
        nbf.write(nb, f)
    print("Created notebooks/02_eda.ipynb")

def create_notebook_03():
    nb = nbf.v4.new_notebook()
    nb.cells = [
        nbf.v4.new_markdown_cell("# 03 - Feature Selection Experiments & Feature Contract\n\nEvaluates variance thresholding, ANOVA F-statistic ranking, and evaluates k=50, 100, 200, 500, 1000 features."),
        nbf.v4.new_code_cell("""import json
import joblib
import pandas as pd

# Load feature selection report
with open('../reports/feature_selection_report.md', 'r', encoding='utf-8') as f:
    print(f.read())
"""),
        nbf.v4.new_code_cell("""# Inspect Final Selected Feature Schema
with open('../models/feature_schema.json', 'r') as f:
    contract = json.load(f)

print(f"Total Selected Features: {contract['total_selected_features']}")
print("Sample Selected Features (First 25):")
for feat in contract['feature_order'][:25]:
    print(f"  - {feat}")
""")
    ]
    with open("notebooks/03_feature_selection.ipynb", "w", encoding="utf-8") as f:
        nbf.write(nb, f)
    print("Created notebooks/03_feature_selection.ipynb")

def create_notebook_04():
    nb = nbf.v4.new_notebook()
    nb.cells = [
        nbf.v4.new_markdown_cell("# 04 - Multi-Model Benchmarking & Cross-Validation Comparison\n\nCompares 9 classifiers under 5-Fold Stratified Cross-Validation and validation split benchmark."),
        nbf.v4.new_code_cell("""import pandas as pd
import matplotlib.pyplot as plt
import matplotlib.image as mpimg

# Load Validation Benchmark Comparison
df_comp = pd.read_csv('../reports/model_comparison.csv')
display(df_comp.sort_values(by='F1', ascending=False))
"""),
        nbf.v4.new_code_cell("""# 5-Fold Cross Validation Summary
df_cv = pd.read_csv('../reports/cv_results.csv')
display(df_cv[['Model', 'CV_F1_Mean', 'CV_F1_Std', 'CV_Recall_Mean', 'CV_Recall_Std', 'CV_ROCAUC_Mean']])
"""),
        nbf.v4.new_code_cell("""# Display ROC and PR Curves
fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(18, 7))
ax1.imshow(mpimg.imread('../reports/figures/roc_curves.png'))
ax1.axis('off')
ax1.set_title('ROC Curves', fontsize=14)

ax2.imshow(mpimg.imread('../reports/figures/pr_curves.png'))
ax2.axis('off')
ax2.set_title('Precision-Recall Curves', fontsize=14)
plt.tight_layout()
plt.show()
""")
    ]
    with open("notebooks/04_model_comparison.ipynb", "w", encoding="utf-8") as f:
        nbf.write(nb, f)
    print("Created notebooks/04_model_comparison.ipynb")

def create_notebook_05():
    nb = nbf.v4.new_notebook()
    nb.cells = [
        nbf.v4.new_markdown_cell("# 05 - Final Model, Threshold Tuning & Explainable AI (SHAP)\n\nFinal evaluation on held-out test split, threshold optimization trade-offs, and SHAP explainability."),
        nbf.v4.new_code_cell("""import json
import matplotlib.pyplot as plt
import matplotlib.image as mpimg

# Load Decision Threshold Optimization Data
with open('../models/decision_threshold.json', 'r') as f:
    th_data = json.load(f)
print(f"Optimal Decision Threshold: {th_data['optimal_threshold']}")
print(f"Brier Score: {th_data['brier_score']}")
"""),
        nbf.v4.new_code_cell("""# Threshold Tradeoff and Reliability Diagram
fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(16, 6))
ax1.imshow(mpimg.imread('../reports/figures/threshold_tradeoff.png'))
ax1.axis('off')
ax2.imshow(mpimg.imread('../reports/figures/calibration_curve.png'))
ax2.axis('off')
plt.tight_layout()
plt.show()
"""),
        nbf.v4.new_code_cell("""# Global SHAP Summary Plot
plt.figure(figsize=(12, 8))
plt.imshow(mpimg.imread('../reports/figures/shap_summary.png'))
plt.axis('off')
plt.title('Global SHAP Summary', fontsize=14)
plt.show()
"""),
        nbf.v4.new_code_cell("""# Held-Out Test Set Evaluation Report
with open('../reports/test_set_evaluation.md', 'r', encoding='utf-8') as f:
    print(f.read())
""")
    ]
    with open("notebooks/05_final_model.ipynb", "w", encoding="utf-8") as f:
        nbf.write(nb, f)
    print("Created notebooks/05_final_model.ipynb")

def generate_all_notebooks():
    create_notebook_01()
    create_notebook_02()
    create_notebook_03()
    create_notebook_04()
    create_notebook_05()
    print("All 5 notebooks generated successfully.")

if __name__ == "__main__":
    generate_all_notebooks()
