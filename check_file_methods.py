from src.features.apk_extractor import extract_features_from_apk

apk_path = "test_apks/com.best.deskclock_2037.apk"
features, meta = extract_features_from_apk(apk_path)

file_methods = [k for k in features.keys() if k.startswith("File:") or k.startswith("'File:")]
print("File methods extracted:", file_methods)

for k, v in features.items():
    if "listfiles" in k.lower() or "mkdir" in k.lower():
        print(f"  {k} => {v}")
