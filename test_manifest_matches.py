from androguard.core.apk import APK
from androguard.core.dex import DEX
import zipfile
import json
import os

schema = json.load(open("models/feature_schema.json"))
features_200 = set(schema["feature_order"])

for apk_file in os.listdir("test_apks"):
    if not apk_file.endswith(".apk"):
        continue
    apk_path = os.path.join("test_apks", apk_file)
    apk = APK(apk_path)
    print(f"\n=================== {apk_file} ===================")
    
    # 1. Manifest elements
    perms = set(apk.get_permissions())
    acts = set(apk.get_activities())
    srvs = set(apk.get_services())
    recvs = set(apk.get_receivers())
    provs = set(apk.get_providers())
    
    man_all = perms | acts | srvs | recvs | provs
    matched_man = man_all.intersection(features_200)
    print(f"Manifest elements total: {len(man_all)}, Matched in 200 schema: {len(matched_man)}")
    if matched_man:
        print("  Matched manifest elements:", matched_man)
        
    # 2. Intent Filters
    intent_actions = set()
    intent_categories = set()
    intent_data = set()
    
    if hasattr(apk, "xml") and isinstance(apk.xml, dict):
        for xml_name, xml_root in apk.xml.items():
            if xml_root is not None:
                for f_elem in xml_root.findall(".//intent-filter"):
                    for a in f_elem.findall("action"):
                        for v in a.attrib.values():
                            intent_actions.add(str(v))
                    for c in f_elem.findall("category"):
                        for v in c.attrib.values():
                            intent_categories.add(str(v))
                    for d in f_elem.findall("data"):
                        for v in d.attrib.values():
                            intent_data.add(str(v))
                            
    matched_acts = intent_actions.intersection(features_200)
    matched_cats = intent_categories.intersection(features_200)
    print(f"Intent actions found: {len(intent_actions)}, Matched in schema: {len(matched_acts)}")
    if matched_acts:
        print("  Matched actions:", matched_acts)
    print(f"Intent categories found: {len(intent_categories)}, Matched in schema: {len(matched_cats)}")
    if matched_cats:
        print("  Matched categories:", matched_cats)
