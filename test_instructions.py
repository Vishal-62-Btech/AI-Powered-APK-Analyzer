import zipfile
from androguard.core.dex import DEX

apk_path = "test_apks/com.best.deskclock_2037.apk"
with zipfile.ZipFile(apk_path, "r") as z:
    for n in z.namelist():
        if n.endswith(".dex"):
            d = DEX(z.read(n))
            print(f"Loaded DEX {n}: {len(d.get_classes())} classes")
            sample_count = 0
            for c in d.get_classes():
                for m in c.get_methods():
                    code = m.get_code()
                    if code:
                        bc = code.get_bc()
                        for ins in bc.get_instructions():
                            op = ins.get_name()
                            if op in ("iget-object", "iput-object", "sget-object", "sput-object"):
                                output = ins.get_output()
                                c_name = m.get_class_name()
                                m_name = m.get_name()
                                parts = output.split(", ")
                                field_target = parts[-1] if parts else output
                                sig = f"{c_name} => {m_name} => {op} => {field_target}"
                                sample_count += 1
                                if sample_count <= 10:
                                    print("  Sample signature:", sig)
                    if sample_count >= 10:
                        break
                if sample_count >= 10:
                    break
            break
