from src.features.apk_extractor import extract_features_from_apk
from src.features.contract import load_feature_schema

schema = load_feature_schema()
features_200 = schema["feature_order"]

apk_path = "test_apks/com.best.deskclock_2037.apk"
features, meta = extract_features_from_apk(apk_path)

exact_matched = []
case_insensitive_matched = []

feat_keys_lower = {k.lower(): k for k in features.keys()}

for f in features_200:
    clean_f = f.strip(" '\"")
    if clean_f in features:
        exact_matched.append(clean_f)
    elif clean_f.lower() in feat_keys_lower:
        orig = feat_keys_lower[clean_f.lower()]
        case_insensitive_matched.append((f, orig, features[orig]))

print(f"Exact matched: {len(exact_matched)}")
print(f"Case-insensitive matched (casing mismatches): {len(case_insensitive_matched)}")
for target, actual, val in case_insensitive_matched:
    print(f"  Schema: '{target}' <---> Extracted: '{actual}' (val={val})")
