from src.features.apk_extractor import extract_features_from_apk
from src.features.contract import load_feature_schema

schema = load_feature_schema()
features_200 = schema["feature_order"]

for apk_path in ["test_apks/com.best.deskclock_2037.apk", "test_apks/com.marktka.calculatorYou_33.apk", "test_apks/io.github.acidefluorhydrique.geminiassist_4.apk"]:
    features, meta = extract_features_from_apk(apk_path)
    feat_keys_lower = {k.lower(): k for k in features.keys()}
    
    ci_matches = []
    for f in features_200:
        clean_f = f.strip(" '\"")
        if clean_f not in features and clean_f.lower() in feat_keys_lower:
            orig = feat_keys_lower[clean_f.lower()]
            ci_matches.append((f, orig))
            
    print(f"\n{apk_path}:")
    print(f"  Casing mismatches ({len(ci_matches)}):")
    for f, orig in ci_matches:
        print(f"    Schema: {f} <---> Extracted: {orig}")
