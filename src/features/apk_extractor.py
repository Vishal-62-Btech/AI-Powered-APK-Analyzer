"""
Module: src.features.apk_extractor
Static feature extraction engine for uploaded real Android APK files using Androguard.
Extracts AndroidManifest metadata, declared permissions, components, and intent filters,
and formats them to match the exact feature contract expected by the trained model.
Compatible across Androguard 3.x and 4.x.
"""

import os
import sys
import tempfile
import traceback
from loguru import logger

# Silence noisy low-level Androguard debug/warning logs (ARSC parser, byte padding, etc.)
try:
    logger.disable("androguard")
except Exception:
    pass

from androguard.core.apk import APK

def _safe_call(obj, *method_names, default=None):
    """Safely invokes the first available method from a list of candidate names."""
    for m in method_names:
        if hasattr(obj, m):
            try:
                res = getattr(obj, m)()
                if res is not None:
                    return res
            except Exception:
                pass
    return default

def extract_features_from_apk(apk_path_or_bytes):
    """
    Extracts static features from an Android APK file.
    
    Parameters:
    -----------
    apk_path_or_bytes : str or bytes
        Filepath to the APK on disk, or raw bytes of the APK file.
        
    Returns:
    --------
    tuple : (feature_dict, metadata_dict)
        feature_dict: Feature name -> value mapping for the trained ML model.
        metadata_dict: Human-readable app details (package name, SDK, components, permissions).
    """
    temp_file = None
    if isinstance(apk_path_or_bytes, bytes):
        temp_file = tempfile.NamedTemporaryFile(delete=False, suffix=".apk")
        temp_file.write(apk_path_or_bytes)
        temp_file.flush()
        temp_file.close()
        apk_path = temp_file.name
    else:
        apk_path = apk_path_or_bytes
        
    try:
        apk = APK(apk_path)
        
        # 1. High-level APK Metadata
        package_name = _safe_call(apk, "get_package", default="Unknown")
        # Try getting app_name, fallback to package_name
        try:
            app_name = apk.get_app_name() or package_name
        except Exception:
            app_name = package_name
            
        version_code = _safe_call(apk, "get_androidversion_code", "get_android_version_code", default=1)
        version_name = _safe_call(apk, "get_androidversion_name", "get_android_version_name", default="1.0")
        min_sdk = _safe_call(apk, "get_min_sdk_version", default="N/A")
        target_sdk = _safe_call(apk, "get_target_sdk_version", "get_effective_target_sdk_version", default="N/A")
        
        # 2. Components
        permissions = list(_safe_call(apk, "get_permissions", default=[]) or [])
        activities = list(_safe_call(apk, "get_activities", default=[]) or [])
        services = list(_safe_call(apk, "get_services", default=[]) or [])
        receivers = list(_safe_call(apk, "get_receivers", default=[]) or [])
        providers = list(_safe_call(apk, "get_providers", default=[]) or [])
        
        # 3. Intent Filters and Actions (Fast single-pass extraction)
        intent_actions = set()
        intent_categories = set()
        
        # Fast extraction directly from parsed manifest XML
        if hasattr(apk, "xml") and isinstance(apk.xml, dict):
            for xml_name, xml_root in apk.xml.items():
                if xml_root is not None:
                    try:
                        for filter_elem in xml_root.findall(".//intent-filter"):
                            for action_elem in filter_elem.findall("action"):
                                for attr_val in action_elem.attrib.values():
                                    if attr_val:
                                        intent_actions.add(str(attr_val))
                            for cat_elem in filter_elem.findall("category"):
                                for attr_val in cat_elem.attrib.values():
                                    if attr_val:
                                        intent_categories.add(str(attr_val))
                    except Exception:
                        pass
                        
        # Fallback if fast pass yielded nothing
        if not intent_actions:
            for comp_type, comp_list in [
                ("activity", activities[:30]),
                ("service", services[:20]),
                ("receiver", receivers[:20])
            ]:
                for comp in comp_list:
                    try:
                        filters = apk.get_intent_filters(comp_type, comp) or {}
                        if isinstance(filters, dict):
                            for action in filters.get("action", []):
                                intent_actions.add(action)
                            for cat in filters.get("category", []):
                                intent_categories.add(cat)
                    except Exception:
                        pass

        # 4. Construct Feature Dictionary matching trained model contract
        feature_dict = {}
        
        # Set numerical metadata
        try:
            v_code_num = float(version_code)
        except (ValueError, TypeError):
            v_code_num = 1.0
            
        feature_dict["num_activities"] = float(len(activities))
        feature_dict["num_services"] = float(len(services))
        feature_dict["num_receivers"] = float(len(receivers))
        feature_dict["num_providers"] = float(len(providers))
        feature_dict["num_permissions"] = float(len(permissions))
        feature_dict["num_intent_actions"] = float(len(intent_actions))
        feature_dict["version_code"] = v_code_num
        feature_dict["is_valid_APK"] = 1.0 if _safe_call(apk, "is_valid_APK", default=True) else 0.0
        
        # Set permissions indicators
        for perm in permissions:
            perm_str = str(perm)
            feature_dict[perm_str] = 1.0
            short_perm = perm_str.replace("android.permission.", "")
            feature_dict[short_perm] = 1.0
            
        # Set intent actions and categories indicators
        for act in intent_actions:
            act_str = str(act)
            feature_dict[act_str] = 1.0
            feature_dict[f"'{act_str}'"] = 1.0
            feature_dict[act_str.replace("android.intent.action.", "")] = 1.0
            
        for cat in intent_categories:
            cat_str = str(cat)
            feature_dict[cat_str] = 1.0
            feature_dict[f"'{cat_str}'"] = 1.0

        # Calculate File Hash and Size
        sha256_hash = "N/A"
        file_size_bytes = 0
        file_size_human = "N/A"
        try:
            import hashlib
            with open(apk_path, "rb") as f:
                content = f.read()
                sha256_hash = hashlib.sha256(content).hexdigest()
                file_size_bytes = len(content)
                if file_size_bytes >= 1024 * 1024:
                    file_size_human = f"{file_size_bytes / (1024 * 1024):.2f} MB"
                else:
                    file_size_human = f"{file_size_bytes / 1024:.1f} KB"
        except Exception:
            pass

        # Check Digital Signature and Signer
        is_signed = bool(_safe_call(apk, "is_signed", default=True))
        signer_info = "Android Debug / Self-Signed"
        try:
            certs = _safe_call(apk, "get_certificates", default=[]) or []
            if certs:
                first_cert = certs[0]
                if hasattr(first_cert, "issuer") and first_cert.issuer:
                    signer_info = str(getattr(first_cert.issuer, "human_friendly", first_cert.issuer))
                elif hasattr(first_cert, "subject") and first_cert.subject:
                    signer_info = str(getattr(first_cert.subject, "human_friendly", first_cert.subject))
        except Exception:
            pass
            
        metadata_dict = {
            "app_name": str(app_name),
            "package_name": str(package_name),
            "version_code": str(version_code),
            "version_name": str(version_name),
            "min_sdk": str(min_sdk),
            "target_sdk": str(target_sdk),
            "sha256": sha256_hash,
            "file_size_bytes": file_size_bytes,
            "file_size_human": file_size_human,
            "is_signed": is_signed,
            "signer_info": signer_info,
            "num_permissions": len(permissions),
            "num_activities": len(activities),
            "num_services": len(services),
            "num_receivers": len(receivers),
            "num_providers": len(providers),
            "permissions": sorted([str(p) for p in permissions]),
            "activities": sorted([str(a) for a in activities]),
            "services": sorted([str(s) for s in services]),
            "receivers": sorted([str(r) for r in receivers]),
            "intent_actions": sorted([str(a) for a in intent_actions])
        }
        
        return feature_dict, metadata_dict
        
    finally:
        if temp_file and os.path.exists(temp_file.name):
            try:
                os.unlink(temp_file.name)
            except Exception:
                pass
