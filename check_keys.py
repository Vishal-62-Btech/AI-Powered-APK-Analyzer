from src.features.apk_extractor import extract_features_from_apk

apk_path = "test_apks/com.best.deskclock_2037.apk"
features, meta = extract_features_from_apk(apk_path)

print("How was 'data' extracted?")
for k, v in features.items():
    if k == "data" or "data" in k.lower() and len(k) < 10:
        print(f"  {repr(k)}: {v}")

print("How was 'AL' extracted?")
for k, v in features.items():
    if k == "AL" or "al" in k.lower() and len(k) < 5:
        print(f"  {repr(k)}: {v}")
