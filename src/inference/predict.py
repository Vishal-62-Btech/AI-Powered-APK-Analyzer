"""
Module: src.inference.predict
Production inference engine for real-time APK malware analysis.

Provides:
- Strict Feature Contract enforcement
- Clear distinction between:
  * Malware Likelihood: P(Malicious)
  * Model Confidence: max(P(Benign), P(Malicious))
  * 3-tier Verdict: 🟢 LIKELY SAFE, 🟡 NEEDS CAUTION, 🔴 HIGH RISK
- Two-level SHAP explanation (Level 1 User-friendly + Level 2 Technical details)
"""

import os
import sys
import json
import joblib
import numpy as np
from typing import Dict, Any

from src.features.contract import build_model_input, load_feature_schema
from src.explainability.explainer import APKExplainer


class MalwareInferenceEngine:
    """Production inference engine for real-time APK malware analysis."""
    
    def __init__(
        self,
        model_path="models/best_model.pkl",
        threshold_path="models/decision_threshold.json",
        schema_path="models/feature_schema.json",
        selector_path="models/feature_selector.pkl",
        metadata_path="models/model_metadata.json"
    ):
        self.model_path = model_path
        self.threshold_path = threshold_path
        self.schema_path = schema_path
        self.selector_path = selector_path
        self.metadata_path = metadata_path
        
        self.model = None
        self.schema = None
        self.threshold = 0.50
        self.metadata = {}
        self.explainer = None
        
        self.load_artifacts()
        
    def load_artifacts(self):
        """Loads serialized model, contract schema, threshold, and explainer."""
        if not os.path.exists(self.model_path):
            raise FileNotFoundError(f"Model file not found: {self.model_path}")
            
        self.model = joblib.load(self.model_path)
        self.schema = load_feature_schema(self.schema_path)
        
        if os.path.exists(self.threshold_path):
            with open(self.threshold_path, "r", encoding="utf-8") as f:
                th_data = json.load(f)
                self.threshold = th_data.get("optimal_threshold", 0.50)
                
        if os.path.exists(self.metadata_path):
            with open(self.metadata_path, "r", encoding="utf-8") as f:
                self.metadata = json.load(f)
                
        # Initialize explainer
        try:
            self.explainer = APKExplainer(self.model_path, self.selector_path)
        except Exception as e:
            print(f"Warning: Could not initialize explainer: {e}")
            self.explainer = None

    def analyze_features(self, feature_dict: Dict[str, Any]) -> Dict[str, Any]:
        """
        Main inference entrypoint. Analyzes an extracted APK feature dictionary.
        
        Parameters:
        -----------
        feature_dict : dict
            Dictionary of static features extracted by Androguard (e.g. permissions, actions).
            
        Returns:
        --------
        dict: Complete security assessment with clear distinction between:
              - malware_likelihood: P(malicious)
              - model_confidence: classifier confidence in predicted class
              - verdict: 3-tier verdict (LIKELY_SAFE, NEEDS_CAUTION, HIGH_RISK)
              - user_friendly_factors & top_risk_factors
        """
        # Step 1: Enforce Feature Contract (guarantees exact vector representation)
        input_vector = build_model_input(feature_dict, schema=self.schema)
        
        # Step 2: Probability Prediction
        if hasattr(self.model, "predict_proba"):
            prob_malware = float(self.model.predict_proba(input_vector)[0, 1])
        elif hasattr(self.model, "decision_function"):
            raw_score = float(self.model.decision_function(input_vector)[0])
            prob_malware = float(1.0 / (1.0 + np.exp(-raw_score)))
        else:
            raw_pred = self.model.predict(input_vector)[0]
            prob_malware = float(raw_pred)
            
        prob_benign = float(1.0 - prob_malware)
        malware_likelihood_pct = int(round(prob_malware * 100))
        benign_likelihood_pct = int(round(prob_benign * 100))
        
        # Exact model confidence: confidence in the selected class
        model_confidence_pct = int(round(max(prob_malware, prob_benign) * 100))
        
        # Step 3: Binary Prediction and 3-Tier Human Verdict
        is_malicious = prob_malware >= self.threshold
        prediction_label = "MALICIOUS" if is_malicious else "BENIGN"
        
        if is_malicious or malware_likelihood_pct >= int(self.threshold * 100):
            verdict_level = "HIGH_RISK"
            verdict_title = "HIGH RISK"
            verdict_badge = "🔴 HIGH RISK"
        elif malware_likelihood_pct >= 35:
            verdict_level = "NEEDS_CAUTION"
            verdict_title = "NEEDS CAUTION"
            verdict_badge = "🟡 NEEDS CAUTION"
        else:
            verdict_level = "LIKELY_SAFE"
            verdict_title = "LIKELY SAFE"
            verdict_badge = "🟢 LIKELY SAFE"

        # Step 4: Explainability (Two Levels: User-friendly + Raw Technical)
        user_friendly_factors = []
        top_risk_factors = []
        explanation_narrative = ""
        
        if self.explainer is not None:
            try:
                exp = self.explainer.explain_instance(input_vector, top_k=5)
                user_friendly_factors = exp.get("user_friendly_factors", [])
                top_risk_factors = exp.get("top_risk_factors", [])
                explanation_narrative = exp.get("narrative_explanation", "")
            except Exception as e:
                explanation_narrative = f"Prediction: {verdict_title} with {malware_likelihood_pct}% malware likelihood."
        else:
            explanation_narrative = f"Prediction: {verdict_title} with {malware_likelihood_pct}% malware likelihood."
            
        return {
            "prediction": prediction_label,
            "verdict_level": verdict_level,
            "verdict_title": verdict_title,
            "verdict_badge": verdict_badge,
            "malware_likelihood": round(prob_malware, 4),
            "malware_likelihood_percentage": malware_likelihood_pct,
            "benign_likelihood_percentage": benign_likelihood_pct,
            "model_confidence_percentage": model_confidence_pct,
            # Backward compatibility fields
            "risk_score": round(prob_malware, 4),
            "risk_score_percentage": malware_likelihood_pct,
            "threshold": self.threshold,
            "user_friendly_factors": user_friendly_factors,
            "top_risk_factors": top_risk_factors,
            "explanation": explanation_narrative,
            "model_name": self.metadata.get("model_name", "Extra Trees Classifier"),
            "model_version": self.metadata.get("model_version", "1.0.0"),
            "features_used": len(self.schema["feature_order"])
        }


# Global singleton instance for easy import
_engine_instance = None

def get_inference_engine():
    global _engine_instance
    if _engine_instance is None:
        _engine_instance = MalwareInferenceEngine()
    return _engine_instance

def analyze_features(feature_dict):
    """Convenience functional wrapper for FastAPI and downstream consumers."""
    engine = get_inference_engine()
    return engine.analyze_features(feature_dict)
