"""
Module: src.explainability.explainer
Implements Phase 18: Explainable AI with SHAP.
Provides:
- Global feature importance and SHAP summary plots
- Local per-sample explanations with a 2-level architecture:
  * Level 1 (Normal User): Plain-language translations with status badges (🟢 / 🟡 / 🔴)
  * Level 2 (Technical Details): Raw SHAP attribution values (+0.016, etc.)
- Non-contradictory security explanations aligning with final verdicts
"""

import os
import sys
import joblib
import json
import shap
import pandas as pd
import numpy as np
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt

sys.stdout.reconfigure(encoding='utf-8')

# Knowledge base of human-friendly translations for technical Android manifest & Dalvik features
HUMAN_FEATURE_TRANSLATIONS = {
    "REBOOT": {
        "title": "Device reboot listener",
        "description": "Allows the app to listen for system restarts and resume operating in the background."
    },
    "BOOT_COMPLETED": {
        "title": "Automatic startup on boot",
        "description": "App can launch background services automatically whenever the phone is turned on."
    },
    "RECEIVE_BOOT_COMPLETED": {
        "title": "Automatic startup on boot",
        "description": "App can start working immediately after the phone finishes restarting."
    },
    "VIEW": {
        "title": "Web & content viewer capability",
        "description": "Allows the app to open web links, browser pages, or multimedia files."
    },
    "act=VIEW dat=": {
        "title": "Web & content viewer action",
        "description": "Allows the app to handle web URLs and launch content viewing intents."
    },
    "PICK": {
        "title": "Item picker capability",
        "description": "Allows the app to prompt you to select an item, such as a photo or contact."
    },
    "CREATE_SHORTCUT": {
        "title": "Home screen shortcut creation",
        "description": "Allows the app to add shortcut icons directly to your device home screen."
    },
    "android.intent.extra.REPLACING": {
        "title": "App update listener",
        "description": "Monitors when packages are updated or replaced on the device."
    },
    "JAVA_REFLECTION": {
        "title": "Dynamic code reflection",
        "description": "App accesses internal system functions dynamically, often used in complex libraries or security bypasses."
    },
    "SEND_SMS": {
        "title": "Send SMS messages",
        "description": "Allows the app to send text messages without opening the messaging app."
    },
    "RECEIVE_SMS": {
        "title": "Receive SMS messages",
        "description": "Allows the app to read incoming text messages, such as verification codes."
    },
    "READ_SMS": {
        "title": "Read SMS inbox",
        "description": "Allows the app to read stored text messages on the device."
    },
    "SYSTEM_ALERT_WINDOW": {
        "title": "Draw over other apps (Overlay)",
        "description": "Allows the app to display floating windows on top of any active application."
    },
    "RECORD_AUDIO": {
        "title": "Microphone access",
        "description": "Allows the app to record audio using the device microphone."
    },
    "CAMERA": {
        "title": "Camera access",
        "description": "Allows the app to take photos or record videos."
    },
    "ACCESS_FINE_LOCATION": {
        "title": "Precise GPS location",
        "description": "Allows the app to determine your exact physical location using GPS."
    },
    "ACCESS_COARSE_LOCATION": {
        "title": "Approximate location",
        "description": "Allows the app to estimate your general location using cell towers or Wi-Fi."
    },
    "READ_PHONE_STATE": {
        "title": "Phone status & device identity",
        "description": "Allows reading cellular network info, phone numbers, and call state."
    },
    "WRITE_EXTERNAL_STORAGE": {
        "title": "Modify storage files",
        "description": "Allows saving, editing, or deleting files on shared device storage."
    },
    "READ_EXTERNAL_STORAGE": {
        "title": "Read storage files",
        "description": "Allows viewing photos, documents, and media stored on the phone."
    },
    "GET_ACCOUNTS": {
        "title": "Account list access",
        "description": "Allows the app to see the list of accounts (like Google or email) registered on the phone."
    },
    "WAKE_LOCK": {
        "title": "Prevent device sleep",
        "description": "Allows the app to keep the processor awake to complete background work."
    },
    "INTERNET": {
        "title": "Internet connectivity",
        "description": "Standard permission allowing the app to communicate with online servers."
    },
    "num_activities": {
        "title": "Application screen complexity",
        "description": "Reflects the total number of user-facing screens and interfaces in the app."
    },
    "num_services": {
        "title": "Background service footprint",
        "description": "Reflects the number of background processes declared by the application."
    },
    "num_receivers": {
        "title": "System broadcast receivers",
        "description": "Reflects how many system events (boot, network changes, SMS) the app listens for."
    },
    "num_permissions": {
        "title": "Total requested permissions",
        "description": "Total count of device capabilities requested by the application."
    }
}


class APKExplainer:
    """Production and research explainability engine for APK malware classification."""
    
    def __init__(self, model_path="models/best_model.pkl", selector_path="models/feature_selector.pkl"):
        if not os.path.exists(model_path) or not os.path.exists(selector_path):
            raise FileNotFoundError("Model or feature selector not found. Train the model first.")
            
        self.model = joblib.load(model_path)
        self.bundle = joblib.load(selector_path)
        self.selected_features = self.bundle["selected_features"]
        self.explainer = None
        
    def fit_explainer(self, background_data):
        """Initializes SHAP TreeExplainer or KernelExplainer with background data."""
        try:
            self.explainer = shap.TreeExplainer(self.model)
        except Exception as e:
            self.explainer = shap.Explainer(self.model, background_data)
        return self.explainer
        
    def generate_global_summary(self, sample_data, output_path="reports/figures/shap_summary.png"):
        """Generates and saves global SHAP summary plot."""
        if self.explainer is None:
            self.fit_explainer(sample_data[:100])
            
        shap_values = self.explainer(sample_data[:300])
        
        if len(shap_values.shape) == 3 and shap_values.shape[2] == 2:
            vals = shap_values.values[:, :, 1]
        elif hasattr(shap_values, "values"):
            vals = shap_values.values
        else:
            vals = shap_values
            
        os.makedirs(os.path.dirname(output_path), exist_ok=True)
        plt.figure(figsize=(11, 7))
        shap.summary_plot(
            vals,
            features=sample_data[:300],
            feature_names=[f.replace("android.permission.", "").replace("'", "") for f in self.selected_features],
            max_display=15,
            show=False
        )
        plt.title("Global SHAP Feature Importance (Malware Risk Impact)", fontsize=13, fontweight="bold")
        plt.tight_layout()
        plt.savefig(output_path, dpi=300, bbox_inches="tight")
        plt.close()

    def translate_feature(self, clean_name: str, impact: float) -> dict:
        """Translates a raw technical feature into a user-friendly explanation with risk badges."""
        entry = HUMAN_FEATURE_TRANSLATIONS.get(clean_name)
        if not entry:
            # Check partial matches
            for key, val in HUMAN_FEATURE_TRANSLATIONS.items():
                if key in clean_name:
                    entry = val
                    break

        if entry:
            title = entry["title"]
            desc = entry["description"]
        else:
            title = f"App capability: {clean_name}"
            desc = f"Technical feature declared in the app manifest, evaluated during static security analysis."

        # Assign badge based on impact
        if impact >= 0.05:
            badge = "🔴"
            badge_text = "This feature increased the security risk"
            level = "risk"
        elif impact >= 0.01:
            badge = "🟡"
            badge_text = "This feature needs attention"
            level = "caution"
        else:
            badge = "🟢"
            badge_text = "No major warning from this feature"
            level = "safe"

        return {
            "feature": clean_name,
            "title": title,
            "description": desc,
            "badge": badge,
            "badge_text": badge_text,
            "level": level,
            "shap_impact": round(impact, 4)
        }

    def explain_instance(self, instance_vector, top_k=5):
        """
        Produces local explanation for a single APK input vector.
        
        Returns:
        --------
        dict:
            - user_friendly_factors: List of human-readable explanations with 🟢/🟡/🔴 badges
            - top_risk_factors: Raw technical features with SHAP impacts (for advanced view)
            - top_benign_factors: Benign indicators
            - narrative_explanation: Contextual summary
        """
        if self.explainer is None:
            self.fit_explainer(instance_vector)
            
        shap_val = self.explainer(instance_vector)
        
        if hasattr(shap_val, "values"):
            vals = shap_val.values[0]
            if len(vals.shape) == 2:
                vals = vals[:, 1]
        else:
            vals = shap_val[0]
            
        feature_impacts = []
        for feat_name, impact, val in zip(self.selected_features, vals, instance_vector[0]):
            clean_name = feat_name.replace("android.permission.", "").replace("android.intent.action.", "").replace("'", "")
            feature_impacts.append({
                "feature": clean_name,
                "raw_feature": feat_name,
                "value": float(val),
                "shap_impact": float(impact)
            })
            
        # Positive impact pushes towards MALICIOUS (1)
        # Negative impact pushes towards BENIGN (0)
        # Crucial fix: Only features actually PRESENT (value > 0) in the APK can be reported
        # as active capability risk factors. Zero-valued missing features must NOT be described
        # as app capabilities that increased risk.
        active_risks = [f for f in feature_impacts if f["shap_impact"] > 0 and f["value"] > 0.0]
        missing_risks = [f for f in feature_impacts if f["shap_impact"] > 0 and f["value"] == 0.0]
        
        risk_factors = sorted(active_risks, key=lambda x: x["shap_impact"], reverse=True)[:top_k]
        top_missing_artifacts = sorted(missing_risks, key=lambda x: x["shap_impact"], reverse=True)[:top_k]
        benign_factors = sorted([f for f in feature_impacts if f["shap_impact"] < 0], key=lambda x: x["shap_impact"])[:top_k]
        
        # Build user-friendly factors for active declared capabilities
        user_friendly_factors = []
        for rf in risk_factors:
            user_friendly_factors.append(self.translate_feature(rf["feature"], rf["shap_impact"]))

        # Build honest narrative explanation
        if risk_factors:
            top_risks = [f"{r['feature']} (+{r['shap_impact']:.3f})" for r in risk_factors[:3]]
            narrative = f"Active static capabilities contributing to risk assessment include: {', '.join(top_risks)}."
        elif top_missing_artifacts:
            narrative = (
                "No active malicious permissions or high-risk bytecode payloads were detected. "
                "The statistical risk score was influenced by missing training dataset artifacts rather than detected threats."
            )
        else:
            narrative = "No suspicious static features were flagged during analysis."
            
        return {
            "user_friendly_factors": user_friendly_factors,
            "top_risk_factors": risk_factors,
            "top_missing_artifacts": top_missing_artifacts,
            "top_benign_factors": benign_factors,
            "narrative_explanation": narrative
        }


if __name__ == "__main__":
    print("APKExplainer module ready.")
