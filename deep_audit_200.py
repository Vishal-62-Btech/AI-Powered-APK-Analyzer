import json
import zipfile
from androguard.core.apk import APK
from androguard.core.dex import DEX
from src.features.contract import load_feature_schema

schema = load_feature_schema()
features_200 = schema["feature_order"]

apk_path = "test_apks/com.best.deskclock_2037.apk"
apk = APK(apk_path)

perms = set(apk.get_permissions())
acts = set(apk.get_activities())
srvs = set(apk.get_services())
recvs = set(apk.get_receivers())
provs = set(apk.get_providers())

# Read DEX strings and methods
dex_strings = set()
dex_methods = set()
dex_classes = set()

with zipfile.ZipFile(apk_path, "r") as z:
    for n in z.namelist():
        if n.endswith(".dex"):
            try:
                d = DEX(z.read(n))
                for s in d.get_strings():
                    dex_strings.add(str(s))
                for m in d.get_methods():
                    dex_methods.add(str(m))
                    c_full = str(m.get_class_name()).strip("L;").replace("/", ".")
                    simple_c = c_full.split(".")[-1]
                    m_name = str(m.get_name())
                    dex_methods.add(f"{simple_c}:{m_name}")
                    dex_methods.add(f"{c_full}:{m_name}")
                    dex_methods.add(f"{m.get_class_name()}->{m_name}")
                for c in d.get_classes():
                    dex_classes.add(str(c.get_name()))
            except Exception as e:
                print("DEX error:", e)

print(f"Total DEX strings found: {len(dex_strings)}")
print(f"Total DEX methods found: {len(dex_methods)}")
print(f"Total DEX classes found: {len(dex_classes)}")

# Now test each of the 200 features to see where it exists in the APK!
found_in_strings = []
found_in_methods = []
found_in_manifest = []
found_in_classes = []
not_found_anywhere = []

for f in features_200:
    clean_f = f.strip(" '\"")
    in_str = clean_f in dex_strings
    in_meth = clean_f in dex_methods
    in_cls = clean_f in dex_classes
    in_man = (clean_f in perms or clean_f in acts or clean_f in srvs or clean_f in recvs or clean_f in provs)
    
    if in_str:
        found_in_strings.append(f)
    elif in_meth:
        found_in_methods.append(f)
    elif in_cls:
        found_in_classes.append(f)
    elif in_man:
        found_in_manifest.append(f)
    else:
        # Check partial/case-insensitive
        not_found_anywhere.append(f)

print(f"\nOf the 200 features in deskclock APK:")
print(f"  Found exact match in DEX strings: {len(found_in_strings)}")
print(f"  Found exact match in DEX methods: {len(found_in_methods)}")
print(f"  Found in Manifest: {len(found_in_manifest)}")
print(f"  Found in DEX Classes: {len(found_in_classes)}")
print(f"  Not found anywhere in APK: {len(not_found_anywhere)}")

print("\n--- Found in DEX strings ---")
for s in found_in_strings[:20]:
    print("  ", s)

print("\n--- Checking which missing features are actually inside DEX strings with slight naming or prefix differences ---")
fuzzy_matches = []
for f in not_found_anywhere:
    clean_f = f.strip(" '\"")
    # Check if clean_f substring exists in dex_strings
    matches = [s for s in dex_strings if clean_f in s or s in clean_f and len(s) > 10]
    if matches:
        fuzzy_matches.append((f, matches[:2]))

print(f"Fuzzy/substring matches found for: {len(fuzzy_matches)} features:")
for f, m in fuzzy_matches[:20]:
    print(f"  Feature: {f} => Matches: {m}")
