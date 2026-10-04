"""
CLI Inference Script: predict.py
Runs malware analysis and SHAP explanation on a sample APK feature input.
Usage:
    python predict.py
    python predict.py --json sample_features.json
"""

import os
import sys
import json
import argparse

sys.stdout.reconfigure(encoding='utf-8')

from src.inference.predict import analyze_features

def main():
    parser = argparse.ArgumentParser(description="AI-Powered APK Malware Inference CLI")
    parser.add_argument("--json", type=str, help="Path to JSON file containing extracted APK static features")
    parser.add_argument("--demo", action="store_true", help="Run a demonstration using a simulated malicious APK feature profile")
    args = parser.parse_args()
    
    if args.json and os.path.exists(args.json):
        with open(args.json, "r", encoding="utf-8") as f:
            features = json.load(f)
        print(f"Loaded features from {args.json}")
    else:
        # Default test profile: Typical banking trojan / SMS malware signature
        print("Running analysis on demonstration feature profile (Banking / SMS Trojan pattern)...")
        features = {
            "android.permission.INTERNET": 1,
            "android.permission.SEND_SMS": 1,
            "android.permission.READ_SMS": 1,
            "android.permission.RECEIVE_SMS": 1,
            "android.permission.READ_PHONE_STATE": 1,
            "android.permission.RECEIVE_BOOT_COMPLETED": 1,
            "android.permission.WRITE_EXTERNAL_STORAGE": 1,
            "android.intent.action.BOOT_COMPLETED": 1,
            "num_activities": 6,
            "num_permissions": 12,
            "num_services": 3
        }
        
    result = analyze_features(features)
    
    print("\n" + "="*60)
    print("APK SECURITY ANALYSIS REPORT")
    print("="*60)
    print(f"VERDICT:                {result['prediction']}")
    print(f"RISK SCORE:             {result['risk_score_percentage']}% ({result['risk_score']:.4f})")
    print(f"DECISION THRESHOLD:     {result['threshold']:.2f}")
    print(f"MODEL VERSION:          {result['model_name']} v{result['model_version']}")
    print(f"FEATURES EVALUATED:     {result['features_used']}")
    print("\nTOP RISK CONTRIBUTORS (SHAP Impact):")
    for r in result["top_risk_factors"]:
        print(f"  [+] {r['feature']:30s} -> Value: {r['value']:<5.1f} | Risk Impact: +{r['shap_impact']:.4f}")
    print("\nEXPLAINABLE AI SUMMARY:")
    print(f"  {result['explanation']}")
    print("="*60)

if __name__ == "__main__":
    main()
