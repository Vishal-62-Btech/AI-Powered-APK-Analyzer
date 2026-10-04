"""
Module: src.inference.family_classifier
Implements Malware & Security Analysis with realistic capability detection.

Provides:
- Pluggable ML Malware Family Classifier supporting future multi-class model weights (models/family_model.pkl).
- Honest status reporting: "Specific malware type: Not determined by current model (Binary Classifier active)".
- Realistic Observed Capabilities engine detecting declared sensitive permissions and components
  (Microphone, Camera, Location, Phone status, SMS, Overlay, Storage).
- Clear scientific distinction: permissions indicate requested access, not confirmed malicious activity.
"""

import os
import joblib
from typing import Dict, Any, List, Optional


class BaseFamilyClassifier:
    """Abstract interface for malware family classification models."""
    def predict(self, input_vector: Any, feature_dict: Dict[str, Any]) -> Dict[str, Any]:
        raise NotImplementedError


class PluggableMLFamilyClassifier(BaseFamilyClassifier):
    """
    Production-grade pluggable family classification engine.
    If a multi-class model weights file exists (models/family_model.pkl), it loads and performs
    probabilistic multi-class inference. If not, it reports exact architectural status honestly.
    """
    def __init__(self, model_path: str = "models/family_model.pkl"):
        self.model_path = model_path
        self.model = None
        self.classes = []
        self.is_loaded = False
        self._try_load_model()

    def _try_load_model(self):
        if os.path.exists(self.model_path):
            try:
                data = joblib.load(self.model_path)
                if isinstance(data, dict) and "model" in data:
                    self.model = data["model"]
                    self.classes = data.get("classes", [])
                else:
                    self.model = data
                    self.classes = getattr(self.model, "classes_", [])
                self.is_loaded = True
            except Exception as e:
                print(f"Warning: Failed to load family model from {self.model_path}: {e}")
                self.is_loaded = False

    def predict(self, input_vector: Any, feature_dict: Dict[str, Any]) -> Dict[str, Any]:
        """
        Executes ML family prediction if model is available; otherwise returns honest unranked status.
        """
        if not self.is_loaded or self.model is None:
            return {
                "available": False,
                "status": "Not determined by the current model (Binary Classifier active) / Not available for the current model",
                "model_type": "Binary Classifier (Benign vs Malicious)",
                "reason": "The current model is trained for binary classification (Benign vs Malicious). It is not trained to identify the specific malware family.",
                "predicted_family": None,
                "confidence": None,
                "alternative_families": []
            }

        try:
            if hasattr(self.model, "predict_proba") and input_vector is not None:
                probs = self.model.predict_proba(input_vector)[0]
                sorted_indices = probs.argsort()[::-1]
                
                top_idx = sorted_indices[0]
                top_class = str(self.classes[top_idx]) if len(self.classes) > top_idx else f"Class_{top_idx}"
                top_conf = round(float(probs[top_idx]) * 100, 1)

                alternatives = []
                for idx in sorted_indices[1:4]:
                    cls_name = str(self.classes[idx]) if len(self.classes) > idx else f"Class_{idx}"
                    alternatives.append({
                        "family": cls_name,
                        "confidence": round(float(probs[idx]) * 100, 1)
                    })

                return {
                    "available": True,
                    "status": "ML Family Prediction Complete",
                    "model_type": "Multi-Class Family Classifier",
                    "predicted_family": top_class,
                    "confidence": top_conf,
                    "alternative_families": alternatives
                }
            else:
                pred = self.model.predict(input_vector)[0]
                return {
                    "available": True,
                    "status": "ML Family Prediction Complete (Discrete)",
                    "model_type": "Multi-Class Family Classifier",
                    "predicted_family": str(pred),
                    "confidence": None,
                    "alternative_families": []
                }
        except Exception as e:
            return {
                "available": False,
                "status": f"Inference Error: {str(e)}",
                "model_type": "Multi-Class Family Classifier",
                "predicted_family": None,
                "confidence": None,
                "alternative_families": []
            }


class ObservedCapabilityDetector:
    """
    Evaluates real static features extracted from the APK to detect sensitive capabilities.
    Does NOT claim unverified dynamic actions (e.g. 'secretly recorded audio').
    Accurately reports requested permissions and what capabilities they enable.
    """

    def detect_capabilities(
        self,
        feature_dict: Dict[str, Any],
        metadata_dict: Dict[str, Any]
    ) -> Dict[str, Any]:
        """
        Scans extracted APK artifacts for declared sensitive capabilities.
        """
        perms = set(metadata_dict.get("permissions", []))
        short_perms = {p.replace("android.permission.", "").upper() for p in perms}
        
        capabilities = []

        # 1. Audio / Microphone
        if "RECORD_AUDIO" in short_perms:
            capabilities.append({
                "icon": "🎤",
                "name": "Microphone access",
                "description": "The app requests permission to record audio using the device microphone."
            })

        # 2. Camera
        if "CAMERA" in short_perms:
            capabilities.append({
                "icon": "📷",
                "name": "Camera access",
                "description": "The app requests permission to take photos and record videos."
            })

        # 3. Location
        if "ACCESS_FINE_LOCATION" in short_perms or "ACCESS_COARSE_LOCATION" in short_perms or "ACCESS_BACKGROUND_LOCATION" in short_perms:
            capabilities.append({
                "icon": "📍",
                "name": "Location tracking",
                "description": "The app requests access to device geographic coordinates (GPS / cellular / Wi-Fi)."
            })

        # 4. Phone & Cellular Identity
        if "READ_PHONE_STATE" in short_perms or "READ_PHONE_NUMBERS" in short_perms:
            capabilities.append({
                "icon": "📱",
                "name": "Phone information",
                "description": "The app requests access to cellular network state, SIM information, or phone numbers."
            })

        # 5. SMS / Messaging
        if "SEND_SMS" in short_perms or "RECEIVE_SMS" in short_perms or "READ_SMS" in short_perms:
            capabilities.append({
                "icon": "💬",
                "name": "SMS access",
                "description": "The app requests permission to send, receive, or read SMS text messages."
            })

        # 6. Screen Overlay
        if "SYSTEM_ALERT_WINDOW" in short_perms:
            capabilities.append({
                "icon": "🪟",
                "name": "Screen overlay capability",
                "description": "The app requests permission to display windows over other active apps."
            })

        # 7. Contacts & Call Log
        if "READ_CONTACTS" in short_perms or "READ_CALL_LOG" in short_perms:
            capabilities.append({
                "icon": "👥",
                "name": "Contacts or call log access",
                "description": "The app requests permission to view contacts or call history."
            })

        # 8. Device Admin / Install
        if "BIND_DEVICE_ADMIN" in short_perms or "REQUEST_INSTALL_PACKAGES" in short_perms or "INSTALL_PACKAGES" in short_perms:
            capabilities.append({
                "icon": "⚙️",
                "name": "System administration / Package install",
                "description": "The app requests administrative privileges or the ability to prompt package installations."
            })

        # 9. Startup on Boot
        if "RECEIVE_BOOT_COMPLETED" in short_perms:
            capabilities.append({
                "icon": "🔄",
                "name": "Startup after reboot",
                "description": "The app requests permission to launch services automatically when the phone turns on."
            })

        # 10. Java Reflection
        if feature_dict.get("JAVA_REFLECTION", 0) > 0 or feature_dict.get("'JAVA_REFLECTION'", 0) > 0:
            capabilities.append({
                "icon": "⚡",
                "name": "Dynamic Java reflection",
                "description": "The app uses dynamic code reflection, which can be used to call hidden system APIs."
            })

        # Bullet list for quick display
        capability_bullets = [f"{c['icon']} {c['name']}: {c['description']}" for c in capabilities]

        return {
            "capabilities": capabilities,
            "capability_bullets": capability_bullets,
            "total_sensitive_capabilities": len(capabilities),
            "scientific_disclaimer": "These permissions allow an app to access sensitive device features. Permissions alone do not prove that the app is actually using them maliciously."
        }


class MalwareAnalysisEngine:
    """Coordinates ML classification and observed sensitive capabilities."""
    def __init__(self):
        self.ml_classifier = PluggableMLFamilyClassifier()
        self.capability_detector = ObservedCapabilityDetector()

    def analyze(
        self,
        input_vector: Any,
        feature_dict: Dict[str, Any],
        metadata_dict: Dict[str, Any],
        binary_prediction: str,
        binary_confidence: float
    ) -> Dict[str, Any]:
        """
        Executes analysis, separating ML prediction from observed static capabilities.
        """
        ml_res = self.ml_classifier.predict(input_vector, feature_dict)
        cap_res = self.capability_detector.detect_capabilities(feature_dict, metadata_dict)

        # Honest classification summary
        specific_malware_type = ml_res["predicted_family"] if ml_res["available"] else "Not determined by the current model"

        return {
            "binary_prediction": binary_prediction,
            "binary_confidence_pct": int(round(binary_confidence * 100)),
            "ml_family_classification": ml_res,
            "specific_malware_type": specific_malware_type,
            "observed_capabilities": cap_res["capabilities"],
            "capability_bullets": cap_res["capability_bullets"],
            "total_sensitive_capabilities": cap_res["total_sensitive_capabilities"],
            "scientific_disclaimer": cap_res["scientific_disclaimer"],
            # Backwards compatibility fields
            "likely_category": specific_malware_type,
            "family_confidence": ml_res.get("confidence"),
            "potential_behaviors": cap_res["capability_bullets"] if cap_res["capability_bullets"] else ["Standard application execution."],
            "relevant_indicators": cap_res["capability_bullets"] if cap_res["capability_bullets"] else ["No sensitive capabilities flagged."]
        }


# Global singleton
_malware_engine = None

def get_malware_analysis_engine() -> MalwareAnalysisEngine:
    global _malware_engine
    if _malware_engine is None:
        _malware_engine = MalwareAnalysisEngine()
    return _malware_engine

def analyze_malware_family(
    input_vector: Any,
    feature_dict: Dict[str, Any],
    metadata_dict: Dict[str, Any],
    binary_prediction: str,
    binary_confidence: float
) -> Dict[str, Any]:
    """Functional wrapper for malware and capability analysis."""
    engine = get_malware_analysis_engine()
    return engine.analyze(input_vector, feature_dict, metadata_dict, binary_prediction, binary_confidence)
