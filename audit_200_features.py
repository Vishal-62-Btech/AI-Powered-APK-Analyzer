import json
import csv
from collections import defaultdict

schema = json.load(open("models/feature_schema.json"))
features_200 = schema["feature_order"]

print(f"Total features: {len(features_200)}")

# Check for quotes in feature names
with_single_quotes = [f for f in features_200 if f.startswith("'") or f.endswith("'")]
with_double_quotes = [f for f in features_200 if f.startswith('"') or f.endswith('"')]
with_spaces = [f for f in features_200 if " " in f]
print(f"Features with single quotes: {len(with_single_quotes)}")
print(f"Features with double quotes: {len(with_double_quotes)}")
print(f"Features with spaces: {len(with_spaces)}")

# Check prefixes in features_200
prefixes = defaultdict(list)
for f in features_200:
    if f.startswith("android.permission."):
        prefixes["android.permission."].append(f)
    elif f.startswith("android.intent.action."):
        prefixes["android.intent.action."].append(f)
    elif f.startswith("android.intent.category."):
        prefixes["android.intent.category."].append(f)
    elif f.startswith("android.intent.extra."):
        prefixes["android.intent.extra."].append(f)
    elif f.startswith("android.media.intent."):
        prefixes["android.media.intent."].append(f)
    elif f.startswith("com.google."):
        prefixes["com.google."].append(f)
    elif f.startswith("com.android."):
        prefixes["com.android."].append(f)
    elif f.startswith("L"):
        prefixes["Dalvik bytecode signature (L...)"].append(f)
    elif ":" in f and not f.startswith("L"):
        prefixes["API Call Class:Method"].append(f)
    elif f.startswith("num_"):
        prefixes["num_* metrics"].append(f)
    else:
        prefixes["Other / File Magic / Constants"].append(f)

for p, flist in prefixes.items():
    print(f"\n{p} ({len(flist)} features):")
    for item in flist[:10]:
        print(f"   {item}")
    if len(flist) > 10:
        print(f"   ... and {len(flist)-10} more")
