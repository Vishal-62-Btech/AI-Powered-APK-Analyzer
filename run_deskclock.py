import test_enhanced
m = test_enhanced.test_enhanced_extraction('test_apks/com.best.deskclock_2037.apk')
print('DeskClock matched:', len(m))
for f, s in m:
    print('  ', f, f"({s})")
