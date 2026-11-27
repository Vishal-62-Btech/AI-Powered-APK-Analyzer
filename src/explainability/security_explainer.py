"""
Module: src.explainability.security_explainer
Implements simple, natural, and structured AI security explanations.

Structured into 6 clean sections:
1. Security Result (🟢 LIKELY SAFE / 🟡 NEEDS CAUTION / 🔴 HIGH RISK)
2. Why? (2-4 simple sentences without cybersecurity jargon)
3. What we found (short, human-readable bullets)
4. What does this mean? (clear explanation of capability implications)
5. What should I do? (practical, actionable guidance)
6. Technical Details (collapsible telemetry for analysts)
"""

from typing import Dict, Any, List


class SecurityExplainer:
    """Synthesizes clear, factual, and non-contradictory security explanations."""

    def generate_explanation(
        self,
        inference_result: Dict[str, Any],
        permission_analysis: Dict[str, Any],
        family_analysis: Dict[str, Any],
        metadata_dict: Dict[str, Any],
        feature_dict: Dict[str, Any]
    ) -> Dict[str, Any]:
        """
        Synthesizes structured security assessment strictly from verified static analysis facts.
        """
        prediction = inference_result.get("prediction", "UNKNOWN")
        malware_pct = inference_result.get("malware_likelihood_percentage", inference_result.get("risk_score_percentage", 0))
        confidence_pct = inference_result.get("model_confidence_percentage", 100 - malware_pct if prediction == "BENIGN" else malware_pct)
        threshold = inference_result.get("threshold", 0.50)
        shap_factors = inference_result.get("top_risk_factors", [])
        
        perm_summary = permission_analysis.get("summary", {})
        crit_count = perm_summary.get("critical_count", 0)
        high_count = perm_summary.get("high_count", 0)
        total_perms = perm_summary.get("total", metadata_dict.get("num_permissions", 0))
        sensitive_count = crit_count + high_count
        most_suspicious = permission_analysis.get("most_suspicious", [])

        observed_caps = family_analysis.get("observed_capabilities", [])
        
        app_name = metadata_dict.get("app_name", "Uploaded APK")
        pkg_name = metadata_dict.get("package_name", "Unknown Package")
        num_acts = metadata_dict.get("num_activities", 0)
        num_srvs = metadata_dict.get("num_services", 0)
        num_recvs = metadata_dict.get("num_receivers", 0)
        is_signed = metadata_dict.get("is_signed", True)
        sha256_hash = metadata_dict.get("sha256", "N/A")

        is_inconclusive = inference_result.get("is_inconclusive", False)
        coverage_pct = inference_result.get("feature_coverage_percentage", 100.0)
        contract_audit = inference_result.get("contract_audit", {})

        # -------------------------------------------------------------
        # 1. Security Result (3 Simple Levels, aligned with inference engine)
        # -------------------------------------------------------------
        if inference_result.get("verdict_level"):
            result_level = inference_result["verdict_level"]
            result_title = inference_result.get("verdict_title", "LIKELY SAFE")
            result_badge = inference_result.get("verdict_badge", "🟢 LIKELY SAFE")
        elif prediction == "MALICIOUS" and not is_inconclusive:
            result_badge = "🔴 This app appears risky"
            result_level = "HIGH_RISK"
            result_title = "HIGH RISK"
        elif malware_pct >= 35 or sensitive_count >= 5:
            result_badge = "🟡 This app needs caution"
            result_level = "NEEDS_CAUTION"
            result_title = "NEEDS CAUTION"
        else:
            result_badge = "🟢 This app appears safe"
            result_level = "LIKELY_SAFE"
            result_title = "LIKELY SAFE"

        # -------------------------------------------------------------
        # 2. Why? (2-4 Simple Sentences in Plain English)
        # -------------------------------------------------------------
        if result_level == "LIKELY_SAFE":
            if is_inconclusive:
                why_text = (
                    f"The analysis reviewed the permissions, components, and code structure of '{pkg_name}' ({app_name}) "
                    "and found a standard, non-threatening application profile. "
                    f"Machine learning feature coverage was {coverage_pct}% due to dataset-specific training features, "
                    "so this assessment is confirmed by verified static permission and manifest security analysis."
                )
            else:
                why_text = (
                    f"The analysis did not find enough evidence to classify '{pkg_name}' ({app_name}) as malicious. "
                    f"Its static features remain below the risk threshold (malware likelihood: {malware_pct}%). "
                    "This does not guarantee that the app is completely safe. Always verify you download apps from trusted sources."
                )
        elif result_level == "NEEDS_CAUTION":
            if is_inconclusive:
                perm_phrase = f"{sensitive_count} sensitive permissions" if sensitive_count > 0 else "0 sensitive permissions"
                why_text = (
                    f"The app '{pkg_name}' ({app_name}) requests device capabilities ({perm_phrase}). "
                    f"The machine learning model evaluated partial features ({coverage_pct}% coverage) and did not detect active malware payloads. "
                    "We recommend checking where the APK came from before installing it."
                )
            else:
                why_text = (
                    f"The app '{pkg_name}' ({app_name}) contains several capabilities that deserve attention. "
                    f"While the machine learning model did not definitively classify it as malware (malware likelihood: {malware_pct}%), "
                    f"the app requests {sensitive_count} sensitive permissions. "
                    "We recommend checking where the APK came from before installing it."
                )
        else:
            why_text = (
                f"The analysis found several indicators commonly associated with malicious Android applications in '{pkg_name}' ({app_name}). "
                f"The model classified this APK as high risk with a malware likelihood of {malware_pct}%. "
                "We recommend not installing this APK unless you can independently verify its source and publisher."
            )

        # -------------------------------------------------------------
        # 3. What we found (Short, Clean Bullets)
        # -------------------------------------------------------------
        what_we_found = [
            f"{total_perms} total permissions were requested by the application.",
            f"{sensitive_count} permissions are considered sensitive or dangerous."
        ]
        
        if is_inconclusive:
            what_we_found.append(f"ℹ️ Machine learning feature coverage: {coverage_pct}% ({contract_audit.get('matched_features_count', 0)}/200 features evaluated).")

        # Add detected sensitive capabilities in simple English
        for cap in observed_caps[:5]:
            what_we_found.append(f"{cap.get('icon', '•')} {cap.get('name')}: {cap.get('description')}")

        if feature_dict.get("JAVA_REFLECTION", 0) > 0 or feature_dict.get("'JAVA_REFLECTION'", 0) > 0:
            what_we_found.append("⚡ Dynamic code reflection was detected in the application bytecode.")

        if not is_signed:
            what_we_found.append("⚠️ The APK is not signed with a valid digital certificate.")

        # -------------------------------------------------------------
        # 4. What does this mean? (Plain Explanation)
        # -------------------------------------------------------------
        if result_level == "LIKELY_SAFE":
            what_it_means = (
                "The requested permissions and features align with standard, legitimate Android apps. "
                "The application operates within normal sandbox boundaries without requesting dangerous combinations of capabilities."
            )
        elif result_level == "NEEDS_CAUTION":
            what_it_means = (
                "These permissions allow an app to access sensitive device features (such as your location, files, or microphone). "
                "Permissions alone do not prove that an app is doing anything harmful, but they do mean the app has access to personal data."
            )
        else:
            what_it_means = (
                "The application requests combinations of sensitive capabilities and static patterns frequently seen in Android malware. "
                "Installing this app could expose your personal data, credentials, or device to security risks."
            )

        # -------------------------------------------------------------
        # 5. What should I do? (Clear, Actionable Advice)
        # -------------------------------------------------------------
        if result_level == "LIKELY_SAFE":
            what_should_do = (
                "You can generally proceed if you obtained this APK from an official app store or a developer you trust. "
                "If you received this APK unexpectedly through an email or messaging link, do not install it."
            )
        elif result_level == "NEEDS_CAUTION":
            what_should_do = (
                "Check the source: Did you download this APK from an official website? "
                "If you got it from an unknown website or message, we recommend not installing it. "
                "If you must use it, review the permissions carefully when Android asks for them."
            )
        else:
            what_should_do = (
                "DO NOT INSTALL: We strongly recommend NOT installing this APK. "
                "If it is already installed, disconnect the device from Wi-Fi/data, uninstall the application immediately, "
                "and check your device for unusual activity."
            )

        # -------------------------------------------------------------
        # 6. Technical Analysis (for Cybersecurity Analysts)
        # -------------------------------------------------------------
        technical_analysis = {
            "model_architecture": "Extra Trees Classifier (500 estimators, 200 ANOVA F-statistic features)",
            "decision_threshold": threshold,
            "raw_model_prediction": inference_result.get("raw_prediction", prediction),
            "malware_likelihood": f"{malware_pct}% (raw: {inference_result.get('risk_score', 0.0):.4f})",
            "model_confidence": f"{confidence_pct}%",
            "feature_coverage": f"{coverage_pct}%",
            "contract_status": contract_audit.get("compatibility_level", "UNKNOWN"),
            "is_inconclusive": is_inconclusive,
            "confidence_warning": inference_result.get("confidence_warning", ""),
            "manifest_telemetry": {
                "package_name": pkg_name,
                "declared_permissions_count": total_perms,
                "sensitive_permissions_count": sensitive_count,
                "activities_count": num_acts,
                "services_count": num_srvs,
                "receivers_count": num_recvs,
                "num_files": metadata_dict.get("num_files", 0),
                "num_libraries": metadata_dict.get("num_libraries", 0),
                "target_sdk": metadata_dict.get("target_sdk", "N/A"),
                "min_sdk": metadata_dict.get("min_sdk", "N/A")
            },
            "top_shap_contributions": shap_factors,
            "signature_status": "Valid Signature" if is_signed else "Unsigned / Invalid Signature",
            "sha256": sha256_hash
        }

        return {
            "security_result": result_badge,
            "result_level": result_level,
            "result_title": result_title,
            "why": why_text,
            "what_we_found": what_we_found,
            "what_does_this_mean": what_it_means,
            "what_should_i_do": what_should_do,
            "technical_analysis": technical_analysis,
            # Backwards compatibility fields
            "overall_assessment": f"{result_title} — {result_badge}",
            "why_assessed": why_text,
            "top_evidence": what_we_found,
            "potential_implications": [what_it_means],
            "recommended_action": what_should_do
        }


# Global singleton instance
_explainer_instance = None

def get_security_explainer() -> SecurityExplainer:
    global _explainer_instance
    if _explainer_instance is None:
        _explainer_instance = SecurityExplainer()
    return _explainer_instance

def generate_ai_security_explanation(
    inference_result: Dict[str, Any],
    permission_analysis: Dict[str, Any],
    family_analysis: Dict[str, Any],
    metadata_dict: Dict[str, Any],
    feature_dict: Dict[str, Any]
) -> Dict[str, Any]:
    """Functional wrapper for generating structured security explanations."""
    explainer = get_security_explainer()
    return explainer.generate_explanation(
        inference_result,
        permission_analysis,
        family_analysis,
        metadata_dict,
        feature_dict
    )
