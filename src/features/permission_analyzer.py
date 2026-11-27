"""
Module: src.features.permission_analyzer
Implements Feature 2: Smart Permission Analyzer.

Analyzes Android permissions extracted from APKs, categorizing them into:
1. High Risk
2. Medium Risk
3. Low Risk
4. Context-dependent
5. Unclassified

Provides:
- Plain-English explanations and potential abuse vectors for every permission.
- Context-aware intent inference (why legitimate apps request it).
- Detection of suspicious permission combinations (e.g. SMS send/read, Contacts + Internet,
  Audio + Internet, Boot persistence + services).
- Context verification (e.g., Clock / Alarm apps legitimately require Boot and WakeLock).
- Transparent non-malicious separation: permissions represent capability access, not malware proof.
- Full backward-compatibility with existing report generators and UI.
"""

from typing import List, Dict, Any, Optional

# Smart Categories
CAT_HIGH_RISK = "High Risk"
CAT_MEDIUM_RISK = "Medium Risk"
CAT_LOW_RISK = "Low Risk"
CAT_CONTEXT_DEPENDENT = "Context-dependent"
CAT_UNCLASSIFIED = "Unclassified"

# Comprehensive Permission Knowledge Base
PERMISSION_KNOWLEDGE_BASE: Dict[str, Dict[str, Any]] = {
    # -------------------------------------------------------------
    # HIGH RISK PERMISSIONS (Critical surveillance, financial, overlay, admin)
    # -------------------------------------------------------------
    "SEND_SMS": {
        "risk_level": "CRITICAL",
        "smart_category": CAT_HIGH_RISK,
        "weight": 25,
        "explanation": "Allows the app to send text messages in the background without opening the messaging app.",
        "potential_abuse": [
            "Sending unauthorized SMS messages to premium-rate subscription numbers",
            "Spreading SMS spam links to device contacts",
            "Covertly communicating with remote command servers over cellular text"
        ],
        "default_intent": "SMS messaging apps, transactional notifications, or OTP verification",
        "is_context_dependent": False
    },
    "RECEIVE_SMS": {
        "risk_level": "CRITICAL",
        "smart_category": CAT_HIGH_RISK,
        "weight": 25,
        "explanation": "Allows the app to intercept and read incoming SMS messages as they arrive.",
        "potential_abuse": [
            "Intercepting one-time passwords (OTP) and bank transaction confirmation codes",
            "Silently deleting security alerts from banks before the user sees them",
            "Harvesting personal communications"
        ],
        "default_intent": "Automated OTP verification, default messaging apps, or emergency dispatch",
        "is_context_dependent": False
    },
    "READ_SMS": {
        "risk_level": "CRITICAL",
        "smart_category": CAT_HIGH_RISK,
        "weight": 22,
        "explanation": "Allows the app to read all text messages stored on the phone.",
        "potential_abuse": [
            "Reading sensitive financial messages, bank statements, and personal credentials",
            "Harvesting historic two-factor authentication tokens",
            "Extracting private conversation history"
        ],
        "default_intent": "SMS backup tools, messaging managers, or financial expense tracking",
        "is_context_dependent": False
    },
    "WRITE_SMS": {
        "risk_level": "CRITICAL",
        "smart_category": CAT_HIGH_RISK,
        "weight": 20,
        "explanation": "Allows the app to modify, delete, or create text messages in the device message store.",
        "potential_abuse": [
            "Deleting bank notification messages to hide unauthorized transactions",
            "Injecting fake text messages into the user's inbox",
            "Tampering with security audit trails"
        ],
        "default_intent": "Default SMS application functions or message synchronization",
        "is_context_dependent": False
    },
    "SYSTEM_ALERT_WINDOW": {
        "risk_level": "CRITICAL",
        "smart_category": CAT_HIGH_RISK,
        "weight": 24,
        "explanation": "Allows the app to draw floating windows on top of any other active application.",
        "potential_abuse": [
            "Displaying phishing login screens over legitimate banking and payment apps",
            "Clickjacking attacks tricking users into clicking invisible permissions buttons",
            "Locking the screen to demand ransom payments (Ransomware)"
        ],
        "default_intent": "Floating chat heads, screen recorders, accessibility tools, or floating utilities",
        "is_context_dependent": False
    },
    "BIND_DEVICE_ADMIN": {
        "risk_level": "CRITICAL",
        "smart_category": CAT_HIGH_RISK,
        "weight": 30,
        "explanation": "Grants the application administrative privileges over the phone operating system.",
        "potential_abuse": [
            "Preventing the user from uninstalling or removing the application",
            "Remotely locking the screen, changing passcodes, or erasing phone storage",
            "Enforcing restrictive device-wide policies without user authorization"
        ],
        "default_intent": "Enterprise device management (MDM), anti-theft security tools, or parental control apps",
        "is_context_dependent": False
    },
    "RECORD_AUDIO": {
        "risk_level": "HIGH",
        "smart_category": CAT_MEDIUM_RISK,
        "weight": 18,
        "explanation": "Allows the app to record sound through the device microphone at any time.",
        "potential_abuse": [
            "Secretly recording private conversations, phone calls, and ambient audio",
            "Streaming microphone audio to remote surveillance servers"
        ],
        "default_intent": "Voice messaging, voice assistants, audio recording utilities, or VoIP calls",
        "is_context_dependent": False
    },
    "CAMERA": {
        "risk_level": "HIGH",
        "smart_category": CAT_HIGH_RISK,
        "weight": 18,
        "explanation": "Allows the app to take photos and capture video using the phone cameras.",
        "potential_abuse": [
            "Secretly taking photos or recording video without user knowledge",
            "Capturing sensitive documents, private moments, or physical surroundings"
        ],
        "default_intent": "Photography apps, video conferencing, QR code scanners, or social media sharing",
        "is_context_dependent": False
    },
    "ACCESS_FINE_LOCATION": {
        "risk_level": "HIGH",
        "smart_category": CAT_HIGH_RISK,
        "weight": 16,
        "explanation": "Allows the app to determine your exact physical location using GPS satellites.",
        "potential_abuse": [
            "Stalking or building detailed movement logs of the user's daily habits",
            "Exfiltrating precise coordinates to third-party ad networks or tracking brokers"
        ],
        "default_intent": "Navigation, map routing, fitness tracking, ride-sharing, or localized weather",
        "is_context_dependent": False
    },
    "ACCESS_BACKGROUND_LOCATION": {
        "risk_level": "HIGH",
        "smart_category": CAT_HIGH_RISK,
        "weight": 20,
        "explanation": "Allows continuous tracking of the user's GPS coordinates even when the app is closed.",
        "potential_abuse": [
            "Permanent background tracking without visible indicators to the user",
            "Draining battery and collecting round-the-clock physical whereabouts"
        ],
        "default_intent": "Navigation in background, geofencing, safety check-ins, or delivery driver tracking",
        "is_context_dependent": False
    },
    "READ_CONTACTS": {
        "risk_level": "HIGH",
        "smart_category": CAT_HIGH_RISK,
        "weight": 16,
        "explanation": "Allows the app to read all stored contacts, names, phone numbers, and email addresses.",
        "potential_abuse": [
            "Exfiltrating address books to spam databases or telemarketing services",
            "Harvesting contact lists for phishing and social engineering campaigns"
        ],
        "default_intent": "Contact synchronization, phone dialers, social networking, or messaging invite tools",
        "is_context_dependent": False
    },
    "WRITE_CONTACTS": {
        "risk_level": "HIGH",
        "smart_category": CAT_HIGH_RISK,
        "weight": 14,
        "explanation": "Allows the app to add, change, or delete contacts stored on the phone.",
        "potential_abuse": [
            "Injecting malicious contacts or modifying legitimate contact telephone numbers",
            "Deleting emergency contacts or contact information"
        ],
        "default_intent": "Contact managers, vCard importers, or corporate directory synchronizers",
        "is_context_dependent": False
    },
    "READ_CALL_LOG": {
        "risk_level": "HIGH",
        "smart_category": CAT_HIGH_RISK,
        "weight": 18,
        "explanation": "Allows the app to read the phone's call history, including incoming, outgoing, and missed calls.",
        "potential_abuse": [
            "Reconstructing personal call patterns and relationship graphs",
            "Gathering sensitive caller phone numbers and call durations"
        ],
        "default_intent": "Default phone dialers, spam call blockers, or call recording utilities",
        "is_context_dependent": False
    },
    "CALL_PHONE": {
        "risk_level": "HIGH",
        "smart_category": CAT_HIGH_RISK,
        "weight": 16,
        "explanation": "Allows the app to initiate telephone calls directly without opening the phone dialer.",
        "potential_abuse": [
            "Placing stealthy phone calls to expensive international or premium toll numbers",
            "Connecting voice eavesdropping lines in the background"
        ],
        "default_intent": "Speed dial widgets, hands-free automotive apps, or default phone dialers",
        "is_context_dependent": False
    },
    "REQUEST_INSTALL_PACKAGES": {
        "risk_level": "CRITICAL",
        "smart_category": CAT_HIGH_RISK,
        "weight": 22,
        "explanation": "Allows the app to prompt installation of new APK packages from unknown sources.",
        "potential_abuse": [
            "Acting as a 'dropper' to download and install secondary malware packages",
            "Installing rogue companion apps or fake system updates"
        ],
        "default_intent": "Third-party app stores (F-Droid, Amazon Appstore) or browser downloads",
        "is_context_dependent": False
    },
    "INSTALL_PACKAGES": {
        "risk_level": "CRITICAL",
        "smart_category": CAT_HIGH_RISK,
        "weight": 25,
        "explanation": "Allows the application to install new software packages directly onto the device.",
        "potential_abuse": [
            "Silently installing malware or adware payloads without user interaction"
        ],
        "default_intent": "System package installers and device management agents",
        "is_context_dependent": False
    },

    # -------------------------------------------------------------
    # CONTEXT-DEPENDENT PERMISSIONS (Legitimate for clocks/media/tools; suspicious if mismatched)
    # -------------------------------------------------------------
    "RECEIVE_BOOT_COMPLETED": {
        "risk_level": "CRITICAL",
        "smart_category": CAT_CONTEXT_DEPENDENT,
        "weight": 14,
        "explanation": "Allows the app to automatically start tasks as soon as the phone finishes turning on.",
        "potential_abuse": [
            "Achieving automatic reboot persistence for background services without user initiation",
            "Immediately reactivating background surveillance or battery-draining services"
        ],
        "default_intent": "Scheduling alarms, morning widgets, background sync, or persistent reminders",
        "is_context_dependent": True,
        "context_note": "Expected and legitimate for Alarm, Clock, Calendar, Messaging, and Launcher apps. Unusual for simple offline calculators, wallpapers, or games."
    },
    "WAKE_LOCK": {
        "risk_level": "MEDIUM",
        "smart_category": CAT_CONTEXT_DEPENDENT,
        "weight": 8,
        "explanation": "Allows the app to prevent the phone processor from sleeping when the screen turns off.",
        "potential_abuse": [
            "Keeping the CPU awake to run unauthorized background tasks, mining, or tracking",
            "Excessive battery consumption"
        ],
        "default_intent": "Playing background audio, running navigation routes, sounding alarm clocks, or downloading files",
        "is_context_dependent": True,
        "context_note": "Standard for Clocks, Music Players, Video streaming, and GPS navigation. Should be justified by active background features."
    },
    "FOREGROUND_SERVICE": {
        "risk_level": "MEDIUM",
        "smart_category": CAT_CONTEXT_DEPENDENT,
        "weight": 10,
        "explanation": "Allows the app to run persistent background services with an ongoing notification icon.",
        "potential_abuse": [
            "Keeping background services permanently active while evading OS task killers"
        ],
        "default_intent": "Music playback, ongoing file downloads, step tracking, or active alarms",
        "is_context_dependent": True,
        "context_note": "Legitimate for any app that performs ongoing user-initiated tasks like music playback, timers, or health tracking."
    },
    "FOREGROUND_SERVICE_SPECIAL_USE": {
        "risk_level": "MEDIUM",
        "smart_category": CAT_CONTEXT_DEPENDENT,
        "weight": 10,
        "explanation": "Allows specialized background execution requiring specific operational justification.",
        "potential_abuse": ["Persistent background execution bypassing background restrictions"],
        "default_intent": "Alarm clocks, emergency response, or device migration services",
        "is_context_dependent": True,
        "context_note": "Common in Android 14+ alarm and system utility apps."
    },
    "SCHEDULE_EXACT_ALARM": {
        "risk_level": "LOW",
        "smart_category": CAT_CONTEXT_DEPENDENT,
        "weight": 6,
        "explanation": "Allows the app to wake the device at an exact, millisecond-precise time.",
        "potential_abuse": ["Unnecessary device wakeups and battery drain if abused by casual apps"],
        "default_intent": "Alarm clocks, timers, reminder notifications, or calendar event alerts",
        "is_context_dependent": True,
        "context_note": "Standard requirement for any alarm clock, timer, or calendar app."
    },
    "USE_EXACT_ALARM": {
        "risk_level": "LOW",
        "smart_category": CAT_CONTEXT_DEPENDENT,
        "weight": 6,
        "explanation": "Enables scheduling precise alarms without special user permission grants on newer Android versions.",
        "potential_abuse": ["Frequent precise wakeups"],
        "default_intent": "Alarm clocks, stopwatches, and reminder utilities",
        "is_context_dependent": True,
        "context_note": "Essential for reliable alarm clock functionality on Android 13+."
    },
    "REQUEST_IGNORE_BATTERY_OPTIMIZATIONS": {
        "risk_level": "MEDIUM",
        "smart_category": CAT_CONTEXT_DEPENDENT,
        "weight": 12,
        "explanation": "Requests permission to bypass Android battery saver restrictions to stay active in the background.",
        "potential_abuse": [
            "Circumventing battery management to run unthrottled background tasks",
            "Severe battery drain"
        ],
        "default_intent": "Critical alarm clocks, VoIP calling apps, and continuous tracking services",
        "is_context_dependent": True,
        "context_note": "Essential for reliable alarms and critical messaging; unnecessary for casual apps."
    },
    "TURN_SCREEN_ON": {
        "risk_level": "LOW",
        "smart_category": CAT_CONTEXT_DEPENDENT,
        "weight": 5,
        "explanation": "Allows the app to automatically light up the screen from a sleeping state.",
        "potential_abuse": ["Unwanted screen wakeups"],
        "default_intent": "Displaying incoming phone calls or sounding alarm clock ringing screens",
        "is_context_dependent": True,
        "context_note": "Standard for alarm clocks and phone dialers."
    },
    "USE_FULL_SCREEN_INTENT": {
        "risk_level": "MEDIUM",
        "smart_category": CAT_CONTEXT_DEPENDENT,
        "weight": 10,
        "explanation": "Allows the app to display a full-screen notification over the lock screen.",
        "potential_abuse": ["Interrupting active tasks or showing deceptive full-screen prompts"],
        "default_intent": "Incoming phone call screens or full-screen alarm ringing interfaces",
        "is_context_dependent": True,
        "context_note": "Standard for Alarm Clock and Dialing applications."
    },
    "VIBRATE": {
        "risk_level": "MEDIUM",
        "smart_category": CAT_CONTEXT_DEPENDENT,
        "weight": 2,
        "explanation": "Allows the app to vibrate the phone hardware for haptic feedback or alerts.",
        "potential_abuse": ["Annoying repeated vibrations"],
        "default_intent": "Keypress haptic feedback, notification alerts, or alarm ringing",
        "is_context_dependent": True,
        "context_note": "Universal utility capability used by calculators, keyboards, games, and alarms."
    },
    "MODIFY_AUDIO_SETTINGS": {
        "risk_level": "LOW",
        "smart_category": CAT_CONTEXT_DEPENDENT,
        "weight": 4,
        "explanation": "Allows the app to adjust phone speaker volume, mute settings, or audio routing.",
        "potential_abuse": ["Changing ringtone volume without user input"],
        "default_intent": "Media players, alarm volume controls, or sound level managers",
        "is_context_dependent": True,
        "context_note": "Standard for clock, alarm, voice assistant, and audio player apps."
    },

    # -------------------------------------------------------------
    # MEDIUM RISK PERMISSIONS (Storage, Phone State, Network State, Accounts)
    # -------------------------------------------------------------
    "READ_PHONE_STATE": {
        "risk_level": "HIGH",
        "smart_category": CAT_MEDIUM_RISK,
        "weight": 15,
        "explanation": "Allows the app to read phone call state, cellular network information, and device hardware IDs.",
        "potential_abuse": [
            "Tracking users across apps via unique device hardware identifiers (IMEI/IMSI)",
            "Detecting active phone calls to pause recording or spy on call status"
        ],
        "default_intent": "Detecting incoming calls to pause music/games, or carrier network verification",
        "is_context_dependent": False
    },
    "READ_EXTERNAL_STORAGE": {
        "risk_level": "HIGH",
        "smart_category": CAT_MEDIUM_RISK,
        "weight": 12,
        "explanation": "Allows the app to read documents, images, and downloaded files stored on shared phone memory.",
        "potential_abuse": [
            "Reading private user photos, cached documents, and downloaded personal files",
            "Harvesting files stored on the device SD card"
        ],
        "default_intent": "Photo viewing, file management, document editing, or media playback",
        "is_context_dependent": False
    },
    "WRITE_EXTERNAL_STORAGE": {
        "risk_level": "MEDIUM",
        "smart_category": CAT_MEDIUM_RISK,
        "weight": 14,
        "explanation": "Allows the app to modify, write, or delete files stored on shared device storage.",
        "potential_abuse": [
            "Tampering with user documents or modifying other application data",
            "Encrypting files in ransomware attacks",
            "Writing hidden executable scripts to shared storage"
        ],
        "default_intent": "Saving photos, downloading files, exporting backups, or saving game progress",
        "is_context_dependent": False
    },
    "GET_ACCOUNTS": {
        "risk_level": "MEDIUM",
        "smart_category": CAT_MEDIUM_RISK,
        "weight": 12,
        "explanation": "Allows the app to view the list of user accounts (Google, email, social) registered on the phone.",
        "potential_abuse": [
            "Harvesting email addresses and account IDs for user profiling or identity correlation"
        ],
        "default_intent": "Social login, account synchronization, or single sign-on (SSO)",
        "is_context_dependent": False
    },
    "ACCESS_COARSE_LOCATION": {
        "risk_level": "MEDIUM",
        "smart_category": CAT_MEDIUM_RISK,
        "weight": 10,
        "explanation": "Allows the app to estimate your general city or neighborhood location using cell towers and Wi-Fi.",
        "potential_abuse": [
            "Tracking the user's approximate geographic region for ad targeting or profiling"
        ],
        "default_intent": "Local weather, neighborhood news, or coarse location-based features",
        "is_context_dependent": False
    },
    "CHANGE_WIFI_STATE": {
        "risk_level": "LOW",
        "smart_category": CAT_MEDIUM_RISK,
        "weight": 6,
        "explanation": "Allows the app to connect, disconnect, or toggle Wi-Fi network settings.",
        "potential_abuse": ["Toggling Wi-Fi without permission or connecting to rogue access points"],
        "default_intent": "Wi-Fi transfer utilities, IoT device setup, or power management",
        "is_context_dependent": False
    },
    "CHANGE_NETWORK_STATE": {
        "risk_level": "LOW",
        "smart_category": CAT_MEDIUM_RISK,
        "weight": 6,
        "explanation": "Allows the app to modify device network connectivity state.",
        "potential_abuse": ["Disrupting network connectivity or altering proxy routes"],
        "default_intent": "VPN clients, connection managers, or download tools",
        "is_context_dependent": False
    },

    # -------------------------------------------------------------
    # LOW RISK PERMISSIONS (Standard, normal capabilities)
    # -------------------------------------------------------------
    "INTERNET": {
        "risk_level": "LOW",
        "smart_category": CAT_LOW_RISK,
        "weight": 2,
        "explanation": "Allows the app to open network sockets and connect to the internet.",
        "potential_abuse": [
            "Exfiltrating data to online servers if sensitive permissions are also granted",
            "Loading online ads and analytics"
        ],
        "default_intent": "Standard online communication, loading web content, cloud sync, or API calls",
        "is_context_dependent": False
    },
    "ACCESS_NETWORK_STATE": {
        "risk_level": "LOW",
        "smart_category": CAT_LOW_RISK,
        "weight": 2,
        "explanation": "Allows the app to check whether an internet connection is available (Wi-Fi, cellular, offline).",
        "potential_abuse": ["Monitoring when the device connects to the internet to trigger background uploads"],
        "default_intent": "Checking network status before attempting to load online content",
        "is_context_dependent": False
    },
    "ACCESS_WIFI_STATE": {
        "risk_level": "LOW",
        "smart_category": CAT_LOW_RISK,
        "weight": 2,
        "explanation": "Allows the app to view information about current Wi-Fi network connections.",
        "potential_abuse": ["Inspecting Wi-Fi SSID to infer coarse location"],
        "default_intent": "Checking Wi-Fi connectivity before downloading large files",
        "is_context_dependent": False
    },
    "POST_NOTIFICATIONS": {
        "risk_level": "LOW",
        "smart_category": CAT_LOW_RISK,
        "weight": 2,
        "explanation": "Allows the app to send notifications to the status bar (standard in Android 13+).",
        "potential_abuse": ["Displaying spam or marketing push notifications"],
        "default_intent": "Displaying incoming messages, alarm alerts, and task updates",
        "is_context_dependent": False
    },
    "FLASHLIGHT": {
        "risk_level": "LOW",
        "smart_category": CAT_LOW_RISK,
        "weight": 1,
        "explanation": "Allows the app to toggle the camera LED flash.",
        "potential_abuse": ["Draining battery with flash"],
        "default_intent": "Flashlight utilities or camera illumination",
        "is_context_dependent": False
    }
}


class SmartPermissionRiskAnalyzer:
    """Production smart permission assessment engine."""

    def __init__(self):
        self.kb = PERMISSION_KNOWLEDGE_BASE

    def _normalize_name(self, raw_perm: str) -> str:
        """Strips standard Android package prefixes to extract the clean permission name."""
        clean = str(raw_perm).strip().strip("'\"")
        for prefix in ["android.permission.", "com.android.", "com.google.android.c2dm.permission."]:
            if clean.startswith(prefix):
                return clean.replace(prefix, "")
        if "." in clean:
            return clean.split(".")[-1]
        return clean

    def _is_unclassified(self, raw_perm: str, short_name: str) -> bool:
        """Determines if a permission is custom or OEM-specific."""
        if short_name in self.kb:
            return False
        # Custom package indicators
        raw_lower = str(raw_perm).lower()
        if any(oem in raw_lower for oem in ["dynamic_receiver", "power_off_alarm", "sec.android", "huawei", "xiaomi", "oppo", "amazon", "vivo"]):
            return True
        return not raw_lower.startswith("android.permission.")

    def analyze_permissions(
        self,
        permissions: List[str],
        apk_context: Optional[Dict[str, Any]] = None
    ) -> Dict[str, Any]:
        """
        Main analysis entrypoint. Evaluates permissions, classifies them into the 5 smart categories,
        checks context (e.g. alarm clock legitimate capabilities), and finds suspicious combinations.
        """
        apk_context = apk_context or {}
        app_name = (apk_context.get("app_name") or apk_context.get("package_name") or "").lower()
        package_name = (apk_context.get("package_name") or "").lower()
        
        # Check if the app is an alarm clock, audio player, or launcher where background wakeups are expected
        is_clock_or_alarm = any(k in app_name or k in package_name for k in ["clock", "alarm", "timer", "stopwatch"])
        is_media_or_audio = any(k in app_name or k in package_name for k in ["music", "audio", "player", "podcast", "recorder", "radio"])

        if not permissions:
            return {
                "summary": {
                    "total": 0,
                    "high_risk_count": 0,
                    "medium_risk_count": 0,
                    "low_risk_count": 0,
                    "context_dependent_count": 0,
                    "unclassified_count": 0,
                    # Backward compatibility keys
                    "critical_count": 0,
                    "high_count": 0,
                    "medium_count": 0,
                    "low_count": 0
                },
                "distribution": {
                    "high_risk_pct": 0,
                    "medium_risk_pct": 0,
                    "low_risk_pct": 0,
                    "context_dependent_pct": 0,
                    "unclassified_pct": 0,
                    # Backward compatibility keys
                    "critical_pct": 0,
                    "high_pct": 0,
                    "medium_pct": 0,
                    "low_pct": 0
                },
                "smart_categories": {
                    "high_risk": {"title": "High Risk", "count": 0, "percentage": 0, "permissions": []},
                    "medium_risk": {"title": "Medium Risk", "count": 0, "percentage": 0, "permissions": []},
                    "low_risk": {"title": "Low Risk", "count": 0, "percentage": 0, "permissions": []},
                    "context_dependent": {"title": "Context Dependent", "count": 0, "percentage": 0, "permissions": []},
                    "unclassified": {"title": "Unclassified", "count": 0, "percentage": 0, "permissions": []}
                },
                "context_evaluation": {
                    "legitimate_context_detected": False,
                    "app_category": "General Application",
                    "explanation": "",
                    "notes": []
                },
                "most_suspicious": [],
                "compound_risks": [],
                "suspicious_combinations": [],
                "context_notes": [],
                "permissions_detail": [],
                "scientific_disclaimer": "Permissions indicate requested device capabilities. They do not independently prove malicious activity."
            }

        detailed_perms = []
        counts = {
            "CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0,
            CAT_HIGH_RISK: 0,
            CAT_MEDIUM_RISK: 0,
            CAT_LOW_RISK: 0,
            CAT_CONTEXT_DEPENDENT: 0,
            CAT_UNCLASSIFIED: 0
        }
        total_weight = 0
        norm_map = {}
        unique_perms = []
        seen_shorts = set()

        for raw_perm in permissions:
            short_name = self._normalize_name(raw_perm)
            norm_map[short_name] = raw_perm
            if short_name not in seen_shorts:
                unique_perms.append(raw_perm)
                seen_shorts.add(short_name)

            kb_entry = self.kb.get(short_name)
            if kb_entry:
                risk_level = kb_entry["risk_level"]
                smart_cat = kb_entry.get("smart_category", CAT_MEDIUM_RISK)
                weight = kb_entry["weight"]
                explanation = kb_entry["explanation"]
                potential_abuse = kb_entry["potential_abuse"]
                default_intent = kb_entry["default_intent"]
                is_context_dep = kb_entry.get("is_context_dependent", False)
                context_note = kb_entry.get("context_note", "")
            else:
                # Dynamic inference for unlisted or custom permissions
                if self._is_unclassified(raw_perm, short_name):
                    smart_cat = CAT_UNCLASSIFIED
                    risk_level = "LOW"
                    weight = 1
                    explanation = f"App-specific or OEM proprietary permission: {short_name}."
                    potential_abuse = ["App-internal component communication or vendor hardware access"]
                    default_intent = "OEM vendor framework or internal inter-process communication"
                    is_context_dep = False
                    context_note = "Non-standard Android SDK permission."
                elif any(k in short_name for k in ["SMS", "ADMIN", "ROOT", "OVERLAY", "PACKAGE"]):
                    smart_cat = CAT_HIGH_RISK
                    risk_level = "HIGH"
                    weight = 18
                    explanation = f"Sensitive administrative or messaging capability: {short_name}."
                    potential_abuse = ["Potential access to sensitive device resources"]
                    default_intent = "App-specific functionality"
                    is_context_dep = False
                    context_note = ""
                elif any(k in short_name for k in ["BOOT", "WAKE", "ALARM", "SERVICE", "BATTERY"]):
                    smart_cat = CAT_CONTEXT_DEPENDENT
                    risk_level = "MEDIUM"
                    weight = 8
                    explanation = f"System lifecycle and background execution capability: {short_name}."
                    potential_abuse = ["Background task persistence"]
                    default_intent = "Background synchronization, alarms, or notifications"
                    is_context_dep = True
                    context_note = "Common in utilities, alarm clocks, and media applications."
                elif any(k in short_name for k in ["STORAGE", "PHONE", "CONTACT", "ACCOUNTS"]):
                    smart_cat = CAT_MEDIUM_RISK
                    risk_level = "MEDIUM"
                    weight = 10
                    explanation = f"Access to device personal data or storage: {short_name}."
                    potential_abuse = ["Access to stored files or personal records"]
                    default_intent = "App storage or account linking"
                    is_context_dep = False
                    context_note = ""
                else:
                    smart_cat = CAT_LOW_RISK
                    risk_level = "LOW"
                    weight = 2
                    explanation = f"Standard application capability: {short_name}."
                    potential_abuse = ["Standard app operation within sandbox"]
                    default_intent = "General application runtime operation"
                    is_context_dep = False
                    context_note = ""

            counts[risk_level] += 1
            counts[smart_cat] += 1
            total_weight += weight

            detailed_perms.append({
                "name": str(raw_perm),
                "short_name": short_name,
                "risk_level": risk_level,
                "smart_category": smart_cat,
                "weight": weight,
                "explanation": explanation,
                "potential_abuse": potential_abuse,
                "why_requested": default_intent,
                "is_context_dependent": is_context_dep,
                "context_note": context_note,
                "contribution_score": weight
            })

        # Context Notes (Highlight legitimate context for clock / alarm / media apps)
        context_notes = []
        if is_clock_or_alarm:
            context_notes.append(
                "⏰ Clock/Alarm app context detected: WAKE_LOCK, RECEIVE_BOOT_COMPLETED, and EXACT_ALARM "
                "are legitimate and necessary capabilities for sounding alarms reliably when the device sleeps or restarts."
            )
        if is_media_or_audio:
            context_notes.append(
                "🎵 Audio/Media app context detected: MODIFY_AUDIO_SETTINGS, WAKE_LOCK, and FOREGROUND_SERVICE "
                "are expected for continuous background music and audio playback."
            )

        # Evaluate Contextual Suspicious Combinations (Investigation signals, NOT proof of malware)
        short_names_set = set(norm_map.keys())
        compound_risks = []

        def _add_compound(rule_name: str, name: str, severity: str, desc: str, signal: str, perms: list):
            compound_risks.append({
                "rule_name": rule_name,
                "name": name,
                "title": name,
                "combination": " + ".join(perms),
                "severity": severity,
                "risk_level": severity,
                "description": desc,
                "explanation": desc,
                "investigation_signal": signal,
                "permissions": perms
            })

        # 1. READ_SMS + SEND_SMS (SMS Fraud / Interception)
        if "READ_SMS" in short_names_set and "SEND_SMS" in short_names_set:
            _add_compound(
                rule_name="COMBO_SMS_FRAUD",
                name="SMS Read & Send Combination",
                severity="CRITICAL",
                desc="App can both read incoming text messages (including OTPs) and send SMS messages in the background.",
                signal="Verify whether this application is an official default SMS messenger or if it requests SMS access without messaging features.",
                perms=["READ_SMS", "SEND_SMS"]
            )
            for p in detailed_perms:
                if p["short_name"] in ["READ_SMS", "SEND_SMS"]:
                    p["contribution_score"] += 8

        # 2. SEND_SMS + RECEIVE_BOOT_COMPLETED (SMS Trojan Pattern)
        if "SEND_SMS" in short_names_set and "RECEIVE_BOOT_COMPLETED" in short_names_set:
            _add_compound(
                rule_name="COMBO_SMS_BOOT",
                name="SMS Send + Boot Persistence (SMS Trojan Signal)",
                severity="CRITICAL",
                desc="App can automatically start at boot and send outbound SMS messages without user initiation, characteristic of SMS Trojans.",
                signal="Verify if the application is an authorized communication tool. Background SMS dispatch on device reboot is a high-confidence malware indicator.",
                perms=["SEND_SMS", "RECEIVE_BOOT_COMPLETED"]
            )

        # 3. READ_CONTACTS + INTERNET (Contacts Exfiltration)
        if "READ_CONTACTS" in short_names_set and "INTERNET" in short_names_set:
            _add_compound(
                rule_name="COMBO_CONTACTS_EXFIL",
                name="Contacts Access + Internet Communication",
                severity="HIGH",
                desc="App can read your entire address book and establish outbound internet connections.",
                signal="Common in social networking and messaging apps; suspicious in single-player games, flashlights, or simple calculators.",
                perms=["READ_CONTACTS", "INTERNET"]
            )

        # 4. RECORD_AUDIO + INTERNET (Microphone Exfiltration)
        if "RECORD_AUDIO" in short_names_set and "INTERNET" in short_names_set:
            _add_compound(
                rule_name="COMBO_AUDIO_EXFIL",
                name="Microphone Recording + Internet Access",
                severity="HIGH",
                desc="App has microphone access and network capability, enabling remote audio transmission.",
                signal="Expected in VoIP, voice assistant, and messaging tools; inappropriate for non-audio utilities.",
                perms=["RECORD_AUDIO", "INTERNET"]
            )

        # 5. CAMERA + INTERNET (Spyware / Photo Exfiltration)
        if "CAMERA" in short_names_set and "INTERNET" in short_names_set:
            _add_compound(
                rule_name="COMBO_CAMERA_EXFIL",
                name="Camera Capture + Internet Access",
                severity="HIGH",
                desc="App can capture images/video and send them over the internet.",
                signal="Standard in video call, photo sharing, and scanner apps; unjustified in offline tools.",
                perms=["CAMERA", "INTERNET"]
            )

        # 6. ACCESS_FINE_LOCATION + INTERNET (GPS Tracking)
        if "ACCESS_FINE_LOCATION" in short_names_set and "INTERNET" in short_names_set:
            _add_compound(
                rule_name="COMBO_LOCATION_TRACKING",
                name="Precise GPS Location + Internet Access",
                severity="MEDIUM",
                desc="App can determine exact physical coordinates and transmit location data online.",
                signal="Standard in map, taxi, and delivery apps; check if location is necessary for app functionality.",
                perms=["ACCESS_FINE_LOCATION", "INTERNET"]
            )

        # 7. RECEIVE_BOOT_COMPLETED + (FOREGROUND_SERVICE or WAKE_LOCK) (Persistence)
        has_boot = "RECEIVE_BOOT_COMPLETED" in short_names_set
        has_bg_service = any(k in short_names_set for k in ["FOREGROUND_SERVICE", "FOREGROUND_SERVICE_SPECIAL_USE", "WAKE_LOCK"])
        if has_boot and has_bg_service and not is_clock_or_alarm:
            _add_compound(
                rule_name="COMBO_BOOT_PERSISTENCE",
                name="Reboot Startup + Persistent Background Service",
                severity="MEDIUM",
                desc="App starts automatically when the phone boots up and keeps background services running.",
                signal="Expected in alarm clocks and messaging apps; inspect background tasks if this is a casual or single-use utility.",
                perms=["RECEIVE_BOOT_COMPLETED"]
            )

        # 8. SYSTEM_ALERT_WINDOW + (READ_PHONE_STATE or GET_ACCOUNTS) (Overlay Phishing)
        if "SYSTEM_ALERT_WINDOW" in short_names_set and ("READ_PHONE_STATE" in short_names_set or "GET_ACCOUNTS" in short_names_set):
            _add_compound(
                rule_name="COMBO_OVERLAY_PHISHING",
                name="Overlay Screen + Account / Phone Identity",
                severity="CRITICAL",
                desc="App can display floating windows over other apps while accessing phone state or registered accounts (typical overlay phishing vector).",
                signal="Check if app legitimately requires overlay (e.g. chat heads) or if it overlays other banking/login apps.",
                perms=["SYSTEM_ALERT_WINDOW"]
            )

        # 9. REQUEST_INSTALL_PACKAGES / INSTALL_PACKAGES + INTERNET (Dropper Signal)
        has_installer = "REQUEST_INSTALL_PACKAGES" in short_names_set or "INSTALL_PACKAGES" in short_names_set
        if has_installer and "INTERNET" in short_names_set:
            _add_compound(
                rule_name="COMBO_DROPPER_INSTALLER",
                name="Package Installer + Internet (Dropper Signal)",
                severity="CRITICAL",
                desc="App can download arbitrary files from the internet and prompt installation of secondary APK packages.",
                signal="Legitimate only for alternative app stores (e.g. F-Droid) or browser download managers.",
                perms=["REQUEST_INSTALL_PACKAGES" if "REQUEST_INSTALL_PACKAGES" in short_names_set else "INSTALL_PACKAGES", "INTERNET"]
            )

        # 10. BIND_DEVICE_ADMIN + (SYSTEM_ALERT_WINDOW or WRITE_EXTERNAL_STORAGE) (Ransomware Signal)
        if "BIND_DEVICE_ADMIN" in short_names_set and ("WRITE_EXTERNAL_STORAGE" in short_names_set or "SYSTEM_ALERT_WINDOW" in short_names_set):
            _add_compound(
                rule_name="COMBO_ADMIN_RANSOMWARE",
                name="Device Administrator + Storage / Screen Control",
                severity="CRITICAL",
                desc="App combines system administrative control with storage modification or screen lockout capabilities (common in Ransomware).",
                signal="Verify whether device administrator access is justified by enterprise MDM or anti-theft requirements.",
                perms=["BIND_DEVICE_ADMIN"]
            )

        # Sort permissions by contribution_score descending
        detailed_perms.sort(key=lambda x: x["contribution_score"], reverse=True)

        # Ranked Most Suspicious list
        most_suspicious = [p for p in detailed_perms if p["smart_category"] == CAT_HIGH_RISK or p["risk_level"] in ["CRITICAL", "HIGH"]]
        if not most_suspicious:
            most_suspicious = detailed_perms[:4]
        else:
            most_suspicious = most_suspicious[:6]

        total_perms = len(permissions)
        dist = {
            "high_risk_pct": round((counts[CAT_HIGH_RISK] / total_perms) * 100, 1) if total_perms > 0 else 0,
            "medium_risk_pct": round((counts[CAT_MEDIUM_RISK] / total_perms) * 100, 1) if total_perms > 0 else 0,
            "low_risk_pct": round((counts[CAT_LOW_RISK] / total_perms) * 100, 1) if total_perms > 0 else 0,
            "context_dependent_pct": round((counts[CAT_CONTEXT_DEPENDENT] / total_perms) * 100, 1) if total_perms > 0 else 0,
            "unclassified_pct": round((counts[CAT_UNCLASSIFIED] / total_perms) * 100, 1) if total_perms > 0 else 0,
            # Backward compatibility percentages
            "critical_pct": round((counts["CRITICAL"] / total_perms) * 100, 1) if total_perms > 0 else 0,
            "high_pct": round((counts["HIGH"] / total_perms) * 100, 1) if total_perms > 0 else 0,
            "medium_pct": round((counts["MEDIUM"] / total_perms) * 100, 1) if total_perms > 0 else 0,
            "low_pct": round((counts["LOW"] / total_perms) * 100, 1) if total_perms > 0 else 0,
        }

        smart_categories = {
            "high_risk": {
                "title": "High Risk",
                "count": counts[CAT_HIGH_RISK],
                "percentage": dist["high_risk_pct"],
                "permissions": [p["short_name"] for p in detailed_perms if p["smart_category"] == CAT_HIGH_RISK]
            },
            "medium_risk": {
                "title": "Medium Risk",
                "count": counts[CAT_MEDIUM_RISK],
                "percentage": dist["medium_risk_pct"],
                "permissions": [p["short_name"] for p in detailed_perms if p["smart_category"] == CAT_MEDIUM_RISK]
            },
            "low_risk": {
                "title": "Low Risk",
                "count": counts[CAT_LOW_RISK],
                "percentage": dist["low_risk_pct"],
                "permissions": [p["short_name"] for p in detailed_perms if p["smart_category"] == CAT_LOW_RISK]
            },
            "context_dependent": {
                "title": "Context Dependent",
                "count": counts[CAT_CONTEXT_DEPENDENT],
                "percentage": dist["context_dependent_pct"],
                "permissions": [p["short_name"] for p in detailed_perms if p["smart_category"] == CAT_CONTEXT_DEPENDENT]
            },
            "unclassified": {
                "title": "Unclassified",
                "count": counts[CAT_UNCLASSIFIED],
                "percentage": dist["unclassified_pct"],
                "permissions": [p["short_name"] for p in detailed_perms if p["smart_category"] == CAT_UNCLASSIFIED]
            }
        }

        context_eval = {
            "legitimate_context_detected": is_clock_or_alarm,
            "app_category": "Clock / Alarm" if is_clock_or_alarm else "General Application",
            "explanation": "Alarm/Clock app context recognized: Startup persistence and Wake Lock permissions align with expected clock and alarm functions." if is_clock_or_alarm else "",
            "notes": context_notes
        }

        return {
            "summary": {
                "total": total_perms,
                "high_risk_count": counts[CAT_HIGH_RISK],
                "medium_risk_count": counts[CAT_MEDIUM_RISK],
                "low_risk_count": counts[CAT_LOW_RISK],
                "context_dependent_count": counts[CAT_CONTEXT_DEPENDENT],
                "unclassified_count": counts[CAT_UNCLASSIFIED],
                # Backward compatibility keys
                "critical_count": counts["CRITICAL"],
                "high_count": counts["HIGH"],
                "medium_count": counts["MEDIUM"],
                "low_count": counts["LOW"]
            },
            "smart_categories": smart_categories,
            "context_evaluation": context_eval,
            "distribution": dist,
            "most_suspicious": most_suspicious,
            "compound_risks": compound_risks,
            "suspicious_combinations": compound_risks,
            "context_notes": context_notes,
            "permissions_detail": detailed_perms,
            "scientific_disclaimer": "Permissions reflect application capabilities and device access, not definitive proof of malicious behavior."
        }


# Global singleton instance
_analyzer_instance = None

def get_permission_analyzer() -> SmartPermissionRiskAnalyzer:
    global _analyzer_instance
    if _analyzer_instance is None:
        _analyzer_instance = SmartPermissionRiskAnalyzer()
    return _analyzer_instance

def analyze_apk_permissions(permissions: List[str], apk_context: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Convenience functional wrapper for analyzing APK permissions."""
    analyzer = get_permission_analyzer()
    return analyzer.analyze_permissions(permissions, apk_context)
