import zipfile
import json
from androguard.core.apk import APK
from androguard.core.dex import DEX
from src.features.contract import load_feature_schema

schema = load_feature_schema()
features_200 = schema["feature_order"]

def test_enhanced_extraction(apk_path):
    apk = APK(apk_path)
    
    # Manifest components
    perms = set(apk.get_permissions())
    acts = set(apk.get_activities())
    srvs = set(apk.get_services())
    recvs = set(apk.get_receivers())
    provs = set(apk.get_providers())
    
    # DEX analysis
    dex_strings = set()
    dex_classes = set()
    dex_methods = set()
    dex_instructions = set()
    
    with zipfile.ZipFile(apk_path, "r") as z:
        for n in z.namelist():
            if n.endswith(".dex"):
                try:
                    d = DEX(z.read(n))
                    for s in d.get_strings():
                        dex_strings.add(str(s))
                    for c in d.get_classes():
                        c_name = str(c.get_name())
                        dex_classes.add(c_name)
                        for m in c.get_methods():
                            m_name = str(m.get_name())
                            simple_c = c_name.strip("L;").replace("/", ".").split(".")[-1]
                            dex_methods.add(f"{simple_c}:{m_name}")
                            dex_methods.add(f"{simple_c}:{m_name.lower()}")
                            code = m.get_code()
                            if code:
                                bc = code.get_bc()
                                for ins in bc.get_instructions():
                                    op = ins.get_name()
                                    if op in ("iget-object", "iput-object", "sget-object", "sput-object", "invoke-virtual", "invoke-static"):
                                        output = ins.get_output()
                                        parts = output.split(", ")
                                        field_target = parts[-1] if parts else output
                                        sig = f"{c_name} => {m_name} => {op} => {field_target}"
                                        dex_instructions.add(sig)
                except Exception as e:
                    pass
                    
    # Check 200 features
    matched = []
    for f in features_200:
        clean_f = f.strip(" '\"")
        if clean_f in perms or clean_f in acts or clean_f in srvs or clean_f in recvs or clean_f in provs:
            matched.append((f, "manifest"))
        elif clean_f in dex_instructions:
            matched.append((f, "bytecode_instruction"))
        elif clean_f in dex_strings:
            matched.append((f, "dex_string"))
        elif clean_f in dex_methods:
            matched.append((f, "dex_method"))
        elif ":" in clean_f:
            cls, meth = clean_f.split(":", 1)
            # check case insensitive
            found = False
            for dm in dex_methods:
                if dm.lower() == f"{cls.lower()}:{meth.lower()}":
                    matched.append((f, "api_call_ci"))
                    found = True
                    break
        elif f in ["num_files", "num_activities", "num_libraries", "JAVA_REFLECTION", "dynamic_code", "emulator"]:
            matched.append((f, "metric"))
            
    return matched

for apk_file in ["test_apks/com.best.deskclock_2037.apk", "test_apks/com.marktka.calculatorYou_33.apk", "test_apks/io.github.acidefluorhydrique.geminiassist_4.apk"]:
    m = test_enhanced_extraction(apk_file)
    print(f"\n{apk_file}:")
    print(f"Total matched features: {len(m)} / 200")
    for feat, source in m:
        print(f"  {feat} ({source})")
