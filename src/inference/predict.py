"""
Module: src.inference.predict
Production inference engine for real-time APK malware analysis.

Provides:
- Strict Feature Contract enforcement and audit validation
- Real-time diagnostic logging (model version, dimensions, class mapping, raw probabilities)
- Distinction between:
  * Malware Likelihood: P(Malicious)
  * Model Confidence: max(P(Benign), P(Malicious))
  * 3-tier Verdict: 🟢 LIKELY SAFE, 🟡 NEEDS CAUTION, 🔴 HIGH RISK
- Contract-aware evaluation: Detects low feature coverage to prevent false positives from zero-filled dataset artifacts
- Two-level SHAP explanation (Level 1 User-friendly + Level 2 Technical details) with zero-value filtering
"""

import os
import sys
import json
import joblib
import numpy as np
from typing import Dict, Any
from loguru import logger

from src.features.contract import (
    build_model_input,
    load_feature_schema,
    validate_feature_contract,
    MIN_RELIABLE_COVERAGE_PCT
)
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
            logger.warning(f"Could not initialize explainer: {e}")
            self.explainer = None

    def analyze_features(self, feature_dict: Dict[str, Any]) -> Dict[str, Any]:
        """
        Main inference entrypoint. Analyzes an extracted APK feature dictionary.
        
        Parameters:
        -----------
        feature_dict : dict
            Dictionary of static features extracted by Androguard (e.g. permissions, actions, DEX metrics).
            
        Returns:
        --------
        dict: Complete security assessment with clear distinction between:
              - malware_likelihood: P(malicious)
              - model_confidence: classifier confidence in predicted class
              - verdict: 3-tier verdict (LIKELY_SAFE, NEEDS_CAUTION, HIGH_RISK)
              - user_friendly_factors & top_risk_factors
              - contract_audit: feature coverage metrics
        """
        # Step 1: Enforce Feature Contract & Validate Compatibility
        input_vector, contract_audit = build_model_input(feature_dict, schema=self.schema, return_audit=True)
        coverage_pct = contract_audit["feature_coverage_percentage"]
        compatibility_level = contract_audit["compatibility_level"]
        is_compatible = contract_audit["is_compatible"]
        
        # Step 2: Probability Prediction
        model_classes = getattr(self.model, "classes_", np.array([0, 1]))
        
        # Verify class index 1 corresponds to MALICIOUS
        malicious_idx = 1
        if len(model_classes) == 2 and model_classes[0] == 1:
            malicious_idx = 0
            
        if hasattr(self.model, "predict_proba"):
            probs = self.model.predict_proba(input_vector)[0]
            prob_malware = float(probs[malicious_idx])
            prob_benign = float(probs[1 - malicious_idx])
        elif hasattr(self.model, "decision_function"):
            raw_score = float(self.model.decision_function(input_vector)[0])
            prob_malware = float(1.0 / (1.0 + np.exp(-raw_score)))
            prob_benign = float(1.0 - prob_malware)
        else:
            raw_pred = self.model.predict(input_vector)[0]
            prob_malware = float(raw_pred)
            prob_benign = float(1.0 - prob_malware)
            
        malware_likelihood_pct = int(round(prob_malware * 100))
        benign_likelihood_pct = int(round(prob_benign * 100))
        model_confidence_pct = int(round(max(prob_malware, prob_benign) * 100))
        
        # Diagnostic logging
        logger.info(
            f"Model '{self.metadata.get('model_name', 'ExtraTrees')}' v{self.metadata.get('model_version', '1.0')} "
            f"Inference: Vector shape={input_vector.shape}, Matched={contract_audit['matched_features_count']}/200 ({coverage_pct}%), "
            f"Classes={model_classes.tolist()}, P(Benign)={prob_benign:.4f}, P(Malicious)={prob_malware:.4f}, Threshold={self.threshold}"
        )
        
        # Step 3: Raw Model Binary Prediction
        raw_is_malicious = prob_malware >= self.threshold
        raw_prediction_label = "MALICIOUS" if raw_is_malicious else "BENIGN"
        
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
                explanation_narrative = f"Prediction: {raw_prediction_label} with {malware_likelihood_pct}% malware likelihood."
        else:
            explanation_narrative = f"Prediction: {raw_prediction_label} with {malware_likelihood_pct}% malware likelihood."

        # Step 5: Contract-Aware Verdict and Safety Guardrail
        # If feature coverage is low (< 25%), the Extra Trees model was forced to evaluate a vector with 75%+ zeros.
        # In CICMalDroid, benign samples had high counts for 150+ features while malware had zeros;
        # thus an unseen APK defaults to ~54-62% malware probability due to missing dataset artifacts.
        is_inconclusive = not is_compatible
        significant_risk_factors = [f for f in top_risk_factors if f.get("shap_impact", 0) >= 0.01]
        
        if is_inconclusive:
            ml_status = "INCONCLUSIVE_LOW_COVERAGE"
            confidence_warning = (
                f"Feature coverage is low ({coverage_pct}%: {contract_audit['matched_features_count']}/200 matched). "
                f"The model's {malware_likelihood_pct}% probability is largely influenced by missing dataset artifacts "
                "(AndroPyTool/CICMalDroid 2020 training features) rather than verified malicious payloads. "
                "Final security assessment relies primarily on verified manifest and permission security analysis."
            )
            # When ML is inconclusive, verdict is calibrated by active risk factors and permission evidence
            if len(significant_risk_factors) > 0 and malware_likelihood_pct >= 65:
                verdict_level = "NEEDS_CAUTION"
                verdict_title = "NEEDS CAUTION"
                verdict_badge = "🟡 NEEDS CAUTION"
                final_prediction = "NEEDS_CAUTION"
            elif len(significant_risk_factors) > 0:
                verdict_level = "NEEDS_CAUTION"
                verdict_title = "NEEDS CAUTION (INCONCLUSIVE ML)"
                verdict_badge = "🟡 NEEDS CAUTION (INCONCLUSIVE ML)"
                final_prediction = "NEEDS_CAUTION"
            else:
                verdict_level = "LIKELY_SAFE"
                verdict_title = "LIKELY SAFE (INCONCLUSIVE ML)"
                verdict_badge = "🟢 LIKELY SAFE (INCONCLUSIVE ML)"
                final_prediction = "BENIGN"
        else:
            # Full contract compatibility: use direct threshold model decision
            ml_status = "CONFIDENT"
            confidence_warning = ""
            final_prediction = raw_prediction_label
            
            if raw_is_malicious or malware_likelihood_pct >= int(self.threshold * 100):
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

        return {
            "prediction": final_prediction,
            "raw_prediction": raw_prediction_label,
            "verdict_level": verdict_level,
            "verdict_title": verdict_title,
            "verdict_badge": verdict_badge,
            "malware_likelihood": round(prob_malware, 4),
            "malware_likelihood_percentage": malware_likelihood_pct,
            "benign_likelihood_percentage": benign_likelihood_pct,
            "model_confidence_percentage": model_confidence_pct,
            "threshold": self.threshold,
            # Contract Audit Telemetry
            "contract_audit": contract_audit,
            "feature_coverage_percentage": coverage_pct,
            "compatibility_level": compatibility_level,
            "is_inconclusive": is_inconclusive,
            "ml_status": ml_status,
            "confidence_warning": confidence_warning,
            # Backward compatibility fields
            "risk_score": round(prob_malware, 4),
            "risk_score_percentage": malware_likelihood_pct,
            "user_friendly_factors": user_friendly_factors,
            "top_risk_factors": top_risk_factors,
            "explanation": explanation_narrative,
            "model_name": self.metadata.get("model_name", "Extra Trees Classifier"),
            "model_version": self.metadata.get("model_version", "1.0.0"),
            "features_used": len(self.schema["feature_order"])
        }


# Global singleton instance for easy import
_engine_instance = None

def get_inference_engine() -> MalwareInferenceEngine:
    global _engine_instance
    if _engine_instance is None:
        _engine_instance = MalwareInferenceEngine()
    return _engine_instance

def analyze_features(feature_dict: Dict[str, Any]) -> Dict[str, Any]:
    """Convenience functional wrapper for FastAPI and downstream consumers."""
    engine = get_inference_engine()
    return engine.analyze_features(feature_dict)
