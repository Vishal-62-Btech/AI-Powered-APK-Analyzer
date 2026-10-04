"""
Module: src.features.permission_analyzer
Implements Feature 1: Permission Security Analysis.

Analyzes Android permissions extracted from APKs, categorizing them into:
- CRITICAL
- HIGH
- MEDIUM
- LOW

Provides:
- Detailed security explanations and potential abuse vectors
- Context-aware intent inference (why the APK requested it)
- Compound risk scoring based on co-occurring permissions and APK context
- Sorted list of most suspicious permissions and risk distribution statistics
"""

from typing import List, Dict, Any, Optional

# Knowledge base of Android permissions with definitions, risk levels, abuse vectors, and typical intents
PERMISSION_KNOWLEDGE_BASE: Dict[str, Dict[str, Any]] = {
    # -------------------------------------------------------------
    # CRITICAL PERMISSIONS (Direct financial, surveillance, or persistence threat)
    # -------------------------------------------------------------
    "SEND_SMS": {
        "risk_level": "CRITICAL",
        "weight": 25,
        "explanation": "Allows the application to send SMS messages in the background without explicit user confirmation.",
        "potential_abuse": [
            "Unauthorized SMS transmission to premium-rate numbers resulting in financial fraud",
            "Spam campaign propagation to contacts",
            "Exfiltration of stolen sensitive data over cellular channels"
        ],
        "default_intent": "SMS messaging, 2FA/OTP verification, or transactional communications"
    },
    "RECEIVE_SMS": {
        "risk_level": "CRITICAL",
        "weight": 25,
        "explanation": "Allows the application to intercept, monitor, and process incoming SMS messages.",
        "potential_abuse": [
            "Interception of one-time passwords (OTP) and bank transaction authorization codes",
            "Suppression of incoming security alerts from banks or mobile carriers",
            "Private message harvesting"
        ],
        "default_intent": "Automated OTP detection, incoming message handling, or SMS backup services"
    },
    "READ_SMS": {
        "risk_level": "CRITICAL",
        "weight": 22,
        "explanation": "Allows the application to read all stored SMS messages on the device.",
        "potential_abuse": [
            "Harvesting sensitive financial messages, bank statements, and credentials",
            "Surveillance of private communications",
            "Extraction of historic 2FA tokens and verification codes"
        ],
        "default_intent": "SMS backup/restore, message organization, or automated verification"
    },
    "WRITE_SMS": {
        "risk_level": "CRITICAL",
        "weight": 20,
        "explanation": "Allows the application to modify stored SMS messages in the device telephony database.",
        "potential_abuse": [
            "Injecting fraudulent messages into inbox to deceive user",
            "Covert deletion of bank notification messages",
            "Tampering with security audit trails"
        ],
        "default_intent": "Default SMS application functionality or message sync"
    },
    "RECEIVE_BOOT_COMPLETED": {
        "risk_level": "CRITICAL",
        "weight": 20,
        "explanation": "Allows the application to receive the ACTION_BOOT_COMPLETED broadcast broadcasted once the system finishes booting.",
        "potential_abuse": [
            "Achieving automatic reboot persistence without user initiation",
            "Spawning stealthy background spyware services upon system startup",
            "Immediate reactivation of ransomware or botnet listeners"
        ],
        "default_intent": "Scheduling alarms, background sync services, or restoring persistent status notifications"
    },
    "SYSTEM_ALERT_WINDOW": {
        "risk_level": "CRITICAL",
        "weight": 24,
        "explanation": "Allows an app to create windows shown on top of all other applications (overlay capability).",
        "potential_abuse": [
            "Overlay phishing attacks capturing credentials over banking/payment apps",
            "Clickjacking attacks tricking user into granting admin permissions",
            "Ransomware screen lockouts preventing user access to device settings"
        ],
        "default_intent": "Heads-up chat heads, screen recorders, accessibility aids, or floating utilities"
    },
    "BIND_DEVICE_ADMIN": {
        "risk_level": "CRITICAL",
        "weight": 30,
        "explanation": "Allows an application to act as a Device Administrator with deep system privileges.",
        "potential_abuse": [
            "Preventing application uninstallation and resisting removal",
            "Remotely locking the screen, changing PINs, or wiping device storage (Ransomware)",
            "Enforcing restrictive device policies without user consent"
        ],
        "default_intent": "Enterprise mobility management (MDM), anti-theft security apps, or parental controls"
    },
    "RECORD_AUDIO": {
        "risk_level": "CRITICAL",
        "weight": 22,
        "explanation": "Allows an application to access the microphone audio stream.",
        "potential_abuse": [
            "Covert room audio eavesdropping and ambient surveillance",
            "Recording telephone conversations without consent",
            "Acoustic exfiltration of keystrokes or surrounding private activity"
        ],
        "default_intent": "Voice messaging, VoIP calling, audio recording, or voice command recognition"
    },
    "CAMERA": {
        "risk_level": "CRITICAL",
        "weight": 20,
        "explanation": "Allows the application to access device cameras to take photos and record video.",
        "potential_abuse": [
            "Secret photography and video recording of user environment",
            "Visual espionage, blackmail, and unauthorized facial capture",
            "Exfiltration of real-world sensitive documents"
        ],
        "default_intent": "Photography, QR/barcode scanning, document capture, or video calling"
    },
    "READ_PHONE_STATE": {
        "risk_level": "CRITICAL",
        "weight": 18,
        "explanation": "Allows read access to phone state, cellular network info, SIM status, and phone numbers.",
        "potential_abuse": [
            "Device fingerprinting and persistent cross-app user tracking via IMSI/IMEI",
            "Tracking incoming and outgoing phone call states",
            "Targeting malicious payloads based on carrier and telephone number"
        ],
        "default_intent": "Pausing media playback on incoming calls, cellular network diagnostics, or account association"
    },
    "READ_CALL_LOG": {
        "risk_level": "CRITICAL",
        "weight": 20,
        "explanation": "Allows the application to read the user's call log (incoming, outgoing, missed calls).",
        "potential_abuse": [
            "Reconstructing social circles, call frequencies, and personal relationships",
            "Targeted spear-phishing and social engineering",
            "Surveillance of sensitive contacts and confidential conversations"
        ],
        "default_intent": "Caller ID services, contact managers, or call recording applications"
    },
    "WRITE_CALL_LOG": {
        "risk_level": "CRITICAL",
        "weight": 18,
        "explanation": "Allows the application to modify or delete entries in the system call log.",
        "potential_abuse": [
            "Covertly deleting evidence of calls made to premium-rate or spyware numbers",
            "Injecting fake call records to spoof communication logs"
        ],
        "default_intent": "Call history management or backup utilities"
    },
    "READ_CONTACTS": {
        "risk_level": "CRITICAL",
        "weight": 18,
        "explanation": "Allows read access to user contacts, phone numbers, emails, and address book.",
        "potential_abuse": [
            "Mass contact harvesting for spam, extortion, or social engineering campaigns",
            "Worm propagation by targeting harvested contact numbers with phishing links"
        ],
        "default_intent": "Social networking, contact sharing, address book sync, or messaging"
    },
    "WRITE_CONTACTS": {
        "risk_level": "HIGH",
        "weight": 16,
        "explanation": "Allows an application to modify or add contact data stored on the device.",
        "potential_abuse": [
            "Modifying contacts to divert calls/messages to attacker-controlled numbers",
            "Injecting malicious vCards or phishing URLs into address book"
        ],
        "default_intent": "Contact synchronizer, vCard import, or contact management tools"
    },
    "ACCESS_FINE_LOCATION": {
        "risk_level": "CRITICAL",
        "weight": 18,
        "explanation": "Allows access to precise GPS location coordinates.",
        "potential_abuse": [
            "Real-time physical stalking and location surveillance",
            "Inferring home/work addresses, behavioral routines, and sensitive visits",
            "Geo-targeted malware execution"
        ],
        "default_intent": "Turn-by-turn navigation, localized search, delivery tracking, or geotagging"
    },
    "ACCESS_BACKGROUND_LOCATION": {
        "risk_level": "CRITICAL",
        "weight": 22,
        "explanation": "Allows continuous location tracking in the background when the app is not in use.",
        "potential_abuse": [
            "Persistent 24/7 location logging without user awareness",
            "Stealthy mobility tracking and movement profiling"
        ],
        "default_intent": "Fitness tracking, geofencing, ride hailing, or emergency location sharing"
    },
    "INSTALL_PACKAGES": {
        "risk_level": "CRITICAL",
        "weight": 28,
        "explanation": "Allows the application to install new or updated Android packages directly.",
        "potential_abuse": [
            "Dropper behavior installing secondary malicious APK payloads without user consent",
            "Silently replacing legitimate apps with trojanized counterparts"
        ],
        "default_intent": "OEM app stores, system update managers, or enterprise distribution"
    },
    "REQUEST_INSTALL_PACKAGES": {
        "risk_level": "CRITICAL",
        "weight": 22,
        "explanation": "Allows the application to prompt the user to install unknown APK files.",
        "potential_abuse": [
            "Tricking users with fake update prompts to install additional malware components",
            "Acting as a stage-1 dropper/loader for banking trojans"
        ],
        "default_intent": "Alternative app stores, sideloading utilities, or direct in-app update installers"
    },
    "CALL_PHONE": {
        "risk_level": "CRITICAL",
        "weight": 20,
        "explanation": "Allows an application to initiate a phone call without going through the Dialer UI.",
        "potential_abuse": [
            "Initiating covert calls to international or premium numbers generating large phone bills",
            "Eavesdropping via silent call connection"
        ],
        "default_intent": "Direct one-touch emergency calling or speed dial utilities"
    },

    # -------------------------------------------------------------
    # HIGH PERMISSIONS (System modification, broad storage, device state)
    # -------------------------------------------------------------
    "READ_EXTERNAL_STORAGE": {
        "risk_level": "HIGH",
        "weight": 14,
        "explanation": "Allows reading files from shared external storage (SD card / photos / downloads).",
        "potential_abuse": [
            "Stealing personal photos, videos, downloaded documents, and cached databases",
            "Harvesting credentials or tokens stored insecurely on external storage"
        ],
        "default_intent": "Media players, file managers, gallery apps, or document viewers"
    },
    "WRITE_EXTERNAL_STORAGE": {
        "risk_level": "HIGH",
        "weight": 15,
        "explanation": "Allows writing, modifying, or deleting files on shared external storage.",
        "potential_abuse": [
            "Ransomware file encryption targeting user documents and media",
            "Tampering with other apps' shared data or dropping secondary executable binaries"
        ],
        "default_intent": "Saving photos, downloading files, caching offline content, or file management"
    },
    "ACCESS_COARSE_LOCATION": {
        "risk_level": "HIGH",
        "weight": 12,
        "explanation": "Allows access to approximate device location based on cell towers and Wi-Fi networks.",
        "potential_abuse": [
            "Tracking user city, neighborhood, and general movements",
            "Location profiling for ad networks or malicious targeting"
        ],
        "default_intent": "Weather widgets, regional content localization, or targeted advertising"
    },
    "WRITE_SETTINGS": {
        "risk_level": "HIGH",
        "weight": 16,
        "explanation": "Allows an application to read or write the system settings.",
        "potential_abuse": [
            "Disabling lock screen security, enabling untrusted installations, or modifying network configs",
            "Silencing notifications or alarms to conceal malicious operations"
        ],
        "default_intent": "System customization utilities, ringtone selectors, or brightness control widgets"
    },
    "GET_ACCOUNTS": {
        "risk_level": "HIGH",
        "weight": 14,
        "explanation": "Allows access to the list of accounts recognized by the Account Manager (Google, email, etc.).",
        "potential_abuse": [
            "Harvesting primary email addresses and registered account identities",
            "Targeting specific service accounts with phishing attacks"
        ],
        "default_intent": "Single Sign-On (SSO), account synchronization, or autofill"
    },
    "USE_BIOMETRIC": {
        "risk_level": "HIGH",
        "weight": 12,
        "explanation": "Allows the app to trigger biometric authentication dialogs.",
        "potential_abuse": [
            "Deceptive prompts tricking user into authorizing fraudulent financial transactions"
        ],
        "default_intent": "Secure app unlock, payment authorization, or biometric password management"
    },
    "USE_FINGERPRINT": {
        "risk_level": "HIGH",
        "weight": 12,
        "explanation": "Allows the app to use fingerprint hardware for authentication.",
        "potential_abuse": [
            "Deceptive prompts tricking user into authorizing background payments"
        ],
        "default_intent": "Legacy fingerprint authentication"
    },
    "CHANGE_WIFI_STATE": {
        "risk_level": "HIGH",
        "weight": 12,
        "explanation": "Allows applications to connect and disconnect from Wi-Fi access points and configure networks.",
        "potential_abuse": [
            "Forcing connection to rogue Wi-Fi access points to conduct Man-in-the-Middle (MitM) attacks",
            "Disabling Wi-Fi to force high-cost cellular data usage"
        ],
        "default_intent": "Wi-Fi managers, network optimization tools, or IoT device pairing"
    },
    "WAKE_LOCK": {
        "risk_level": "HIGH",
        "weight": 10,
        "explanation": "Allows using PowerManager WakeLocks to keep processor from sleeping or screen from dimming.",
        "potential_abuse": [
            "Continuous background crypto-mining or botnet communications that drain device battery",
            "Preventing device sleep to maintain uninterrupted C2 connections"
        ],
        "default_intent": "Audio playback, fitness GPS tracking, alarm clocks, or video streaming"
    },
    "PROCESS_OUTGOING_CALLS": {
        "risk_level": "HIGH",
        "weight": 16,
        "explanation": "Allows the application to see the number being dialed with an option to redirect or abort the call.",
        "potential_abuse": [
            "Intercepting calls to financial institutions or emergency services",
            "Redirecting calls to toll-fraud or malicious call centers"
        ],
        "default_intent": "Call management, PBX integration, or VoIP forwarding"
    },

    # -------------------------------------------------------------
    # MEDIUM PERMISSIONS (Hardware controls, connectivity info, local sensors)
    # -------------------------------------------------------------
    "BLUETOOTH": {
        "risk_level": "MEDIUM",
        "weight": 6,
        "explanation": "Allows applications to connect to paired Bluetooth devices.",
        "potential_abuse": [
            "Connecting to nearby Bluetooth peripherals or eavesdropping on paired audio headsets"
        ],
        "default_intent": "Bluetooth headphones, smartwatch pairing, or file transfer"
    },
    "BLUETOOTH_ADMIN": {
        "risk_level": "MEDIUM",
        "weight": 8,
        "explanation": "Allows applications to discover and pair Bluetooth devices without user intervention.",
        "potential_abuse": [
            "Scanning and mapping nearby Bluetooth beacons and tracking proximity to physical locations"
        ],
        "default_intent": "Bluetooth device discovery and configuration"
    },
    "ACCESS_NETWORK_STATE": {
        "risk_level": "MEDIUM",
        "weight": 5,
        "explanation": "Allows applications to access information about active networks (e.g. Wi-Fi vs Cellular).",
        "potential_abuse": [
            "Detecting network transitions to time data exfiltration bursts over Wi-Fi"
        ],
        "default_intent": "Checking network connectivity before initiating network requests"
    },
    "ACCESS_WIFI_STATE": {
        "risk_level": "MEDIUM",
        "weight": 6,
        "explanation": "Allows applications to access information about Wi-Fi networks (SSID, BSSID, signal).",
        "potential_abuse": [
            "Inferring physical location via Wi-Fi BSSID database lookups without location permission"
        ],
        "default_intent": "Wi-Fi diagnostics, smart streaming quality adjustment, or local device discovery"
    },
    "CHANGE_NETWORK_STATE": {
        "risk_level": "MEDIUM",
        "weight": 7,
        "explanation": "Allows applications to change network connectivity state.",
        "potential_abuse": [
            "Toggling network connections to disrupt communications or trigger reconnection behaviors"
        ],
        "default_intent": "Network management utilities or VPN connection handlers"
    },
    "VIBRATE": {
        "risk_level": "MEDIUM",
        "weight": 3,
        "explanation": "Allows access to the device vibrator for haptic feedback.",
        "potential_abuse": [
            "Aggressive haptic notifications in adware campaigns"
        ],
        "default_intent": "Haptic feedback for touches, alarms, incoming calls, and game effects"
    },
    "FOREGROUND_SERVICE": {
        "risk_level": "MEDIUM",
        "weight": 7,
        "explanation": "Allows the use of Service.startForeground to run persistent background services with a visible notification.",
        "potential_abuse": [
            "Running persistent background processes indefinitely under the guise of an ongoing task"
        ],
        "default_intent": "Music players, downloads, active navigation, or fitness workouts"
    },
    "NFC": {
        "risk_level": "MEDIUM",
        "weight": 6,
        "explanation": "Allows applications to perform I/O operations over Near Field Communication (NFC).",
        "potential_abuse": [
            "Unauthorized reading of contactless smart cards or relaying NFC credentials"
        ],
        "default_intent": "Contactless payment, transit card reading, or NFC tag interaction"
    },

    # -------------------------------------------------------------
    # LOW PERMISSIONS (Standard benign app operations)
    # -------------------------------------------------------------
    "INTERNET": {
        "risk_level": "LOW",
        "weight": 2,
        "explanation": "Allows applications to open network sockets to communicate over the Internet.",
        "potential_abuse": [
            "Used by malware for Command & Control (C2) communication and exfiltration (standard in 99% of apps)"
        ],
        "default_intent": "Web browsing, downloading content, cloud sync, analytics, and advertisements"
    },
    "FLASHLIGHT": {
        "risk_level": "LOW",
        "weight": 1,
        "explanation": "Allows access to the camera flashlight torch.",
        "potential_abuse": [
            "Minimal direct security risk (can cause battery drain)"
        ],
        "default_intent": "Flashlight utilities or camera flash control"
    },
    "SET_WALLPAPER": {
        "risk_level": "LOW",
        "weight": 2,
        "explanation": "Allows applications to set the desktop wallpaper.",
        "potential_abuse": [
            "Defacing wallpaper in adware or prankware apps"
        ],
        "default_intent": "Wallpaper customization or image gallery apps"
    },
    "MODIFY_AUDIO_SETTINGS": {
        "risk_level": "LOW",
        "weight": 2,
        "explanation": "Allows applications to modify global audio settings (e.g. volume, routing).",
        "potential_abuse": [
            "Muting device audio to conceal unauthorized activity"
        ],
        "default_intent": "Media players, call recorders, or sound profile managers"
    }
}


class PermissionRiskAnalyzer:
    """Analyzes and categorizes Android permissions with context-aware risk scoring."""

    def __init__(self):
        self.kb = PERMISSION_KNOWLEDGE_BASE

    def _normalize_name(self, perm: str) -> str:
        """Strips common Android prefixes to extract standardized short name."""
        clean = str(perm).strip().replace("android.permission.", "")
        if clean.startswith("com.") or "." in clean:
            clean = clean.split(".")[-1]
        return clean.upper()

    def analyze_permissions(
        self,
        permissions: List[str],
        apk_context: Optional[Dict[str, Any]] = None
    ) -> Dict[str, Any]:
        """
        Performs full security analysis on the provided list of permissions.

        Parameters:
        -----------
        permissions : List[str]
            List of declared Android permissions extracted from the APK.
        apk_context : Optional[Dict[str, Any]]
            Additional APK context (e.g. package name, activities count, services count).

        Returns:
        --------
        Dict containing:
            - summary: {critical_count, high_count, medium_count, low_count, total}
            - distribution: percentage breakdown of risk levels
            - most_suspicious: ranked list of top suspicious permissions
            - compound_risks: contextual risk patterns detected
            - permissions_detail: full list of annotated permission objects
        """
        if not permissions:
            return {
                "summary": {
                    "critical_count": 0,
                    "high_count": 0,
                    "medium_count": 0,
                    "low_count": 0,
                    "total": 0
                },
                "distribution": {
                    "critical_pct": 0,
                    "high_pct": 0,
                    "medium_pct": 0,
                    "low_pct": 0
                },
                "most_suspicious": [],
                "compound_risks": [],
                "permissions_detail": []
            }

        detailed_perms = []
        counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
        total_weight = 0
        norm_map = {}

        for raw_perm in permissions:
            short_name = self._normalize_name(raw_perm)
            norm_map[short_name] = raw_perm
            
            kb_entry = self.kb.get(short_name)
            if kb_entry:
                risk_level = kb_entry["risk_level"]
                weight = kb_entry["weight"]
                explanation = kb_entry["explanation"]
                potential_abuse = kb_entry["potential_abuse"]
                default_intent = kb_entry["default_intent"]
            else:
                # Dynamic inference for unrecognized / custom permissions
                if any(k in short_name for k in ["SMS", "BOOT", "ADMIN", "ROOT", "RECORD", "CAMERA", "LOCATION", "INSTALL"]):
                    risk_level = "HIGH"
                    weight = 15
                    explanation = f"App requests sensitive capability: {short_name}."
                    potential_abuse = ["Potential access to sensitive device resources or lifecycle events"]
                    default_intent = "App-specific custom functionality"
                elif any(k in short_name for k in ["STORAGE", "PHONE", "CONTACT", "ACCOUNTS", "SETTINGS"]):
                    risk_level = "MEDIUM"
                    weight = 10
                    explanation = f"App requests access to device data: {short_name}."
                    potential_abuse = ["Access to device storage or personal records"]
                    default_intent = "App data storage or identity management"
                else:
                    risk_level = "LOW"
                    weight = 2
                    explanation = f"Standard or custom application permission: {short_name}."
                    potential_abuse = ["Standard application operation within declared sandbox"]
                    default_intent = "General application runtime operation"

            counts[risk_level] += 1
            total_weight += weight

            detailed_perms.append({
                "name": str(raw_perm),
                "short_name": short_name,
                "risk_level": risk_level,
                "weight": weight,
                "explanation": explanation,
                "potential_abuse": potential_abuse,
                "why_requested": default_intent,
                "contribution_score": weight
            })

        # Evaluate Contextual Compound Risks (Combinations that significantly increase risk)
        compound_risks = []
        short_names_set = set(norm_map.keys())

        # 1. SMS Trojan / Banking C2 pattern
        if ("SEND_SMS" in short_names_set or "RECEIVE_SMS" in short_names_set) and "RECEIVE_BOOT_COMPLETED" in short_names_set:
            compound_risks.append({
                "name": "SMS Trojan / Background C2",
                "severity": "CRITICAL",
                "description": "Combination of SMS interception/transmission with boot persistence allows stealthy background financial fraud."
            })
            # Boost contribution score of these permissions
            for p in detailed_perms:
                if p["short_name"] in ["SEND_SMS", "RECEIVE_SMS", "RECEIVE_BOOT_COMPLETED"]:
                    p["contribution_score"] += 8

        # 2. Banking Overlay Phishing pattern
        if "SYSTEM_ALERT_WINDOW" in short_names_set and ("READ_PHONE_STATE" in short_names_set or "GET_ACCOUNTS" in short_names_set):
            compound_risks.append({
                "name": "Overlay Phishing & Credential Theft",
                "severity": "CRITICAL",
                "description": "App can draw over active windows while inspecting phone state/accounts, typical of banking overlay malware."
            })
            for p in detailed_perms:
                if p["short_name"] in ["SYSTEM_ALERT_WINDOW", "READ_PHONE_STATE", "GET_ACCOUNTS"]:
                    p["contribution_score"] += 6

        # 3. Surveillance Triad
        if ("RECORD_AUDIO" in short_names_set or "CAMERA" in short_names_set) and "ACCESS_FINE_LOCATION" in short_names_set:
            compound_risks.append({
                "name": "Coordinated Surveillance Triad",
                "severity": "HIGH",
                "description": "App possesses both sensor monitoring (audio/camera) and precise GPS tracking capabilities."
            })
            for p in detailed_perms:
                if p["short_name"] in ["RECORD_AUDIO", "CAMERA", "ACCESS_FINE_LOCATION"]:
                    p["contribution_score"] += 5

        # 4. Dropper / Stage-2 Downloader pattern
        if ("INSTALL_PACKAGES" in short_names_set or "REQUEST_INSTALL_PACKAGES" in short_names_set) and "INTERNET" in short_names_set:
            compound_risks.append({
                "name": "Dropper / Malicious Package Sideloading",
                "severity": "CRITICAL",
                "description": "App can download arbitrary payloads over the internet and prompt package installation."
            })
            for p in detailed_perms:
                if p["short_name"] in ["INSTALL_PACKAGES", "REQUEST_INSTALL_PACKAGES"]:
                    p["contribution_score"] += 7

        # 5. Ransomware Lockout pattern
        if "BIND_DEVICE_ADMIN" in short_names_set and ("WRITE_EXTERNAL_STORAGE" in short_names_set or "SYSTEM_ALERT_WINDOW" in short_names_set):
            compound_risks.append({
                "name": "Ransomware Lockout & Storage Tampering",
                "severity": "CRITICAL",
                "description": "App combines device administrator control with storage access or screen locking capabilities."
            })
            for p in detailed_perms:
                if p["short_name"] in ["BIND_DEVICE_ADMIN", "WRITE_EXTERNAL_STORAGE", "SYSTEM_ALERT_WINDOW"]:
                    p["contribution_score"] += 10

        # Sort permissions by contribution_score descending
        detailed_perms.sort(key=lambda x: x["contribution_score"], reverse=True)

        # Build Ranked Most Suspicious list
        most_suspicious = [p for p in detailed_perms if p["risk_level"] in ["CRITICAL", "HIGH"]]
        if not most_suspicious:
            most_suspicious = detailed_perms[:4]
        else:
            most_suspicious = most_suspicious[:6]

        total_perms = len(permissions)
        dist = {
            "critical_pct": round((counts["CRITICAL"] / total_perms) * 100, 1) if total_perms > 0 else 0,
            "high_pct": round((counts["HIGH"] / total_perms) * 100, 1) if total_perms > 0 else 0,
            "medium_pct": round((counts["MEDIUM"] / total_perms) * 100, 1) if total_perms > 0 else 0,
            "low_pct": round((counts["LOW"] / total_perms) * 100, 1) if total_perms > 0 else 0,
        }

        return {
            "summary": {
                "critical_count": counts["CRITICAL"],
                "high_count": counts["HIGH"],
                "medium_count": counts["MEDIUM"],
                "low_count": counts["LOW"],
                "total": total_perms
            },
            "distribution": dist,
            "most_suspicious": most_suspicious,
            "compound_risks": compound_risks,
            "permissions_detail": detailed_perms
        }


# Global singleton instance
_analyzer_instance = None

def get_permission_analyzer() -> PermissionRiskAnalyzer:
    global _analyzer_instance
    if _analyzer_instance is None:
        _analyzer_instance = PermissionRiskAnalyzer()
    return _analyzer_instance

def analyze_apk_permissions(permissions: List[str], apk_context: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Convenience functional wrapper for analyzing APK permissions."""
    analyzer = get_permission_analyzer()
    return analyzer.analyze_permissions(permissions, apk_context)
