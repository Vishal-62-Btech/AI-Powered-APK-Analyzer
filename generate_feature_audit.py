import json
from collections import defaultdict

schema = json.load(open("models/feature_schema.json"))
features_200 = schema["feature_order"]

audit_rows = []

for idx, f in enumerate(features_200):
    clean_f = f.strip(" '\"")
    feat_type = schema["feature_types"].get(f, "unknown")
    default_val = schema["defaults"].get(f, 0.0)
    
    # Categorize
    if clean_f.startswith("android.permission.") or "permission" in clean_f.lower():
        cat = "Permission"
        extract_source = "AndroidManifest.xml <uses-permission>"
    elif clean_f.startswith("android.intent.action.") or clean_f.startswith("act=") or "action" in clean_f.lower():
        cat = "Intent Action"
        extract_source = "Manifest <intent-filter> <action> / DEX Strings"
    elif clean_f.startswith("android.intent.category.") or "category" in clean_f.lower():
        cat = "Intent Category"
        extract_source = "Manifest <intent-filter> <category> / DEX Strings"
    elif "intent.extra" in clean_f.lower() or "extra" in clean_f.lower():
        cat = "Intent Extra"
        extract_source = "DEX Strings / Intent APIs"
    elif clean_f.startswith("L") and "=>" in clean_f:
        cat = "Bytecode Signature"
        extract_source = "DEX Method Instruction Opcode + Target Field"
    elif ":" in clean_f:
        cat = "API Call"
        extract_source = "DEX Method References (Class:Method)"
    elif clean_f.startswith("com.") or clean_f.startswith("org."):
        cat = "Component / SDK Receiver"
        extract_source = "Manifest <receiver>, <service>, <activity>"
    elif clean_f.startswith("num_") or clean_f in ["version_code", "is_valid_APK", "JAVA_REFLECTION", "dynamic_code", "emulator"]:
        cat = "Structural / Statistical Metric"
        extract_source = "Manifest / Zipfile / DEX Structure Analysis"
    elif clean_f in [
        "NET", "AIX", "Bentley/Intergraph", "Maple", "ANIMATION", "SPEECH", "TextScriptMatch",
        "Embedded", "PE32", "8086", "SysEx", "data", "Pascal", "LOCATION", "INPUTMETHODSERVICE",
        "PHP", "AL", "push_alm", "VAX", "HARDWARE", "Text Executable", "Java", "GIF", "fount",
        "FORTRAN", "PEM", "COM", "APP", "GESTURE", "SERVICE", "ImageFileExtensionMismatch",
        "Composite", "RENDERSCRIPT", "RIFF", "LLVM", "DRM", "Minix", "CONTENT", "Keep"
    ]:
        cat = "File Type / Magic String"
        extract_source = "Zipfile member inspection / Magic bytes"
    else:
        cat = "Other Constant / Log Artifact"
        extract_source = "DEX Strings / DroidBox Logcat Artifact"
        
    audit_rows.append({
        "index": idx,
        "feature_name": f,
        "clean_name": clean_f,
        "category": cat,
        "type": feat_type,
        "default": default_val,
        "extract_source": extract_source
    })

print(f"Total audited features: {len(audit_rows)}")
cat_counts = defaultdict(int)
for r in audit_rows:
    cat_counts[r["category"]] += 1

print("\nFeature Category Distribution in 200 Schema:")
for c, cnt in sorted(cat_counts.items(), key=lambda x: x[1], reverse=True):
    print(f"  {c:35s}: {cnt:3d} features ({cnt/200*100:.1f}%)")
    
# Save to json for reference
with open("feature_audit_200_table.json", "w", encoding="utf-8") as f:
    json.dump(audit_rows, f, indent=2)
print("\nSaved feature_audit_200_table.json")
