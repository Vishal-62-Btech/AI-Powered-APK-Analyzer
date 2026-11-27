import json
import pandas as pd

schema = json.load(open("models/feature_schema.json"))
features_200 = schema["feature_order"]

with open("feature_vectors_static.csv", "r", encoding="utf-8", errors="ignore") as f:
    header = f.readline().strip()

# Check quotes in CSV columns
csv_cols_raw = header.split(",")
csv_cols_clean = [c.strip(" '\"") for c in csv_cols_raw]

missing_in_csv = []
for f in features_200:
    clean_f = f.strip(" '\"")
    if clean_f not in csv_cols_clean and f not in csv_cols_raw:
        missing_in_csv.append(f)

print(f"Features in schema not found in CSV raw/clean: {len(missing_in_csv)}")
for m in missing_in_csv[:20]:
    print("  ", repr(m))
