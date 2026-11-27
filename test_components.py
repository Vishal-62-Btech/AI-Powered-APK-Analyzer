from androguard.core.apk import APK
from androguard.core.dex import DEX
import zipfile
import json

schema = json.load(open("models/feature_schema.json"))
features_200 = schema["feature_order"]

apk_path = "test_apks/com.best.deskclock_2037.apk"
apk = APK(apk_path)

receivers = set(apk.get_receivers())
services = set(apk.get_services())
activities = set(apk.get_activities())

print("Deskclock Receivers in manifest:")
for r in receivers:
    print("  ", r)

schema_components = [f for f in features_200 if f.startswith("com.") or f.startswith("org.")]
print("\nSchema components to look for:")
for sc in schema_components:
    in_recvs = sc in receivers
    in_srvs = sc in services
    in_acts = sc in activities
    if in_recvs or in_srvs or in_acts:
        print(f"  FOUND in manifest! {sc}")
    else:
        # Check if in dex classes
        pass
