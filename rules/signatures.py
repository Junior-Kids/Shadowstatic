
# ==========================================
# SIGNATURES: Universal (Python, PHP, Bash, PS1, JS, etc.)
# ==========================================

OBFUSCATION_RULES = {
    "Base64 Encoding": {
        "pattern": r'(base64\.(b64decode|decodebytes)|atob\s*\(|base64_decode\s*\(|FromBase64String)',
        "weight": 2
    },
    "Hex Decoding": {
        "pattern": r'(binascii\.unhexlify|bytes\.fromhex|fromCharCode|unhexlify|\\x[0-9a-fA-F]{2})',
        "weight": 2
    },
    "XOR Operation": {
        "pattern": r'(\^|\bxor\b)',
        "weight": 2
    },
    "Reverse Transformation": {
        "pattern": r'(\[::-1\]|\.reverse\(\)|strrev\s*\()',
        "weight": 1
    },
    "Char-Code Construction": {
        "pattern": r'(chr\(\d+\)|String\.fromCharCode)',
        "weight": 1
    },
    "Gzip/Deflate Payload": {
        "pattern": r'(gzinflate|gzuncompress|zlib\.decompress)',
        "weight": 3
    }
}

BEHAVIOR_RULES = {
    "Dynamic Code Evaluation": {
        # eval/exec (Python/JS/PHP), Invoke-Expression/IEX (PS1), eval (Bash)
        "pattern": r'\b(eval|exec|compile|Invoke-Expression|iex)\s*[\(\s]',
        "weight": 4,
        "category": "code_execution"
    },
    "Payload Write to Disk": {
        # Python, PHP, Bash, PS1
        "pattern": r'(open\s*\(.*?[\'\"]w[\'\"]|fwrite|file_put_contents|Out-File|Set-Content|>\s*\/tmp\/|echo.*>>)',
        "weight": 3,
        "category": "file_write"
    },
    "Shell Command Execution": {
        # Python, PHP, Bash, PS1, C
        "pattern": r'\b(os\.system|subprocess\.(run|Popen|call|check_output)|popen|shell_exec|passthru|system\s*\(|Runtime\.getRuntime\(\)\.exec|Start-Process)',
        "weight": 4,
        "category": "code_execution"
    },
    "Remote Download/Fetch": {
        # Python, JS, Bash, PS1, PHP
        "pattern": r'\b(requests\.(get|post)|urllib\.request|curl\s|wget\s|fetch\s*\(|Invoke-WebRequest|DownloadString|file_get_contents\s*\(\s*[\'"]http)',
        "weight": 2,
        "category": "network"
    },
    "Reverse Shell Pattern": {
        # Python, Bash, PS1, PHP
        "pattern": r'(socket\.socket|SOCK_STREAM|pty\.spawn|bash\s+-i\s+>&|nc\s+-e|fsockopen|TcpClient)',
        "weight": 5,
        "category": "network_backdoor"
    },
    "Sensitive File Access": {
        "pattern": r'(\/etc\/passwd|\/etc\/shadow|id_rsa|\.ssh\/|\.aws\/credentials|\/root\/|SAM\\\\|SYSTEM\\\\|wallet\.dat|Login Data)',
        "weight": 3,
        "category": "credential_access"
    },
    "Persistence Mechanism": {
        # Bash cron, PS1 registry/task, Python systemd
        "pattern": r'(crontab\s+-|\.bashrc|\.profile|reg\s+add|schtasks\s+\/create|systemctl\s+enable)',
        "weight": 3,
        "category": "persistence"
    },
    "Defense Evasion / Anti-Debug": {
        "pattern": r'(ptrace|IsDebuggerPresent|CheckRemoteDebuggerPresent|NtQueryInformationProcess|setenforce\s+0|ufw\s+disable|iptables\s+-F)',
        "weight": 4,
        "category": "defense_evasion"
    }
}

IOC_PATTERNS = {
    "URL": r'https?://[^\s\'"<>]+',
    "IPv4": r'\b(?:\d{1,3}\.){3}\d{1,3}\b',
    "Email": r'[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}'
}

# Private/non-routable ranges: almost always sample/test data, not real IOCs.
IGNORED_IPS = [
    "0.", "127.",
    "10.", "192.168.",
    "172.16.", "172.17.", "172.18.", "172.19.", "172.20.", "172.21.", "172.22.",
    "172.23.", "172.24.", "172.25.", "172.26.", "172.27.", "172.28.", "172.29.",
    "172.30.", "172.31."
]

# Public DNS resolvers: common in legitimate code. Labeled info, not C2.
PUBLIC_DNS_IPS = {
    "1.1.1.1": "Cloudflare DNS", "1.0.0.1": "Cloudflare DNS",
    "8.8.8.8": "Google DNS", "8.8.4.4": "Google DNS",
    "9.9.9.9": "Quad9 DNS", "208.67.222.222": "OpenDNS", "208.67.220.220": "OpenDNS",
}

# Link-local IP still relevant to analysis: 169.254.169.254 is the cloud metadata endpoint (SSRF target).
NOTABLE_IPS = {
    "169.254.169.254": "Cloud metadata endpoint (possible SSRF target)"
}

# ==========================================
# APK SIGNATURES (v3)
# ==========================================

# Dangerous permission -> score weight, matched against names parsed from the binary
# manifest. Total is capped (PERM_SCORE_CAP) so legit apps with many permissions aren't flagged outright.
APK_PERMISSIONS = {
    "SEND_SMS": 6, "READ_SMS": 6, "RECEIVE_SMS": 6,
    "READ_PHONE_STATE": 2, "CALL_PHONE": 3, "READ_CALL_LOG": 4,
    "READ_CONTACTS": 2, "RECORD_AUDIO": 2,
    "SYSTEM_ALERT_WINDOW": 5, "REQUEST_INSTALL_PACKAGES": 5,
    "BIND_ACCESSIBILITY_SERVICE": 8, "BIND_DEVICE_ADMIN": 8,
    "WRITE_SETTINGS": 2,
    "BIND_NOTIFICATION_LISTENER_SERVICE": 6,   # reads all notifications (OTP)
    "BIND_INPUT_METHOD": 3,                    # custom keyboard = potential keylogger
    "BIND_VPN_SERVICE": 2,
    "CAMERA": 2, "ACCESS_BACKGROUND_LOCATION": 3,
    "MANAGE_EXTERNAL_STORAGE": 2, "QUERY_ALL_PACKAGES": 2,
    "REQUEST_IGNORE_BATTERY_OPTIMIZATIONS": 2,
    "RECEIVE_BOOT_COMPLETED": 1,
}

# Permissions declared on components (android:permission on <service>/<receiver>),
# not <uses-permission>. RATs/banking trojans typically do this.
APK_COMPONENT_PERMS = {
    "BIND_ACCESSIBILITY_SERVICE", "BIND_DEVICE_ADMIN",
    "BIND_NOTIFICATION_LISTENER_SERVICE", "BIND_INPUT_METHOD", "BIND_VPN_SERVICE",
}

# Report groupings
APK_PERM_GROUPS = {
    "SMS & Phone": {"SEND_SMS", "READ_SMS", "RECEIVE_SMS", "CALL_PHONE", "READ_CALL_LOG",
                      "READ_PHONE_STATE", "READ_CONTACTS"},
    "Device control": {"BIND_ACCESSIBILITY_SERVICE", "BIND_DEVICE_ADMIN",
                          "BIND_NOTIFICATION_LISTENER_SERVICE", "BIND_INPUT_METHOD",
                          "BIND_VPN_SERVICE", "WRITE_SETTINGS"},
    "Overlay & install": {"SYSTEM_ALERT_WINDOW", "REQUEST_INSTALL_PACKAGES", "QUERY_ALL_PACKAGES"},
    "Surveillance (mic/camera/location)": {"RECORD_AUDIO", "CAMERA", "ACCESS_BACKGROUND_LOCATION"},
    "Background execution": {"RECEIVE_BOOT_COMPLETED", "REQUEST_IGNORE_BATTERY_OPTIMIZATIONS",
                          "FOREGROUND_SERVICE"},
    "Storage": {"MANAGE_EXTERNAL_STORAGE"},
}

# Intent actions indicating auto-start / interception
APK_BOOT_ACTIONS = {"android.intent.action.BOOT_COMPLETED",
                    "android.intent.action.QUICKBOOT_POWERON",
                    "android.intent.action.LOCKED_BOOT_COMPLETED"}
APK_SMS_ACTIONS = {"android.provider.Telephony.SMS_RECEIVED",
                   "android.provider.Telephony.SMS_DELIVER"}

# Generic app labels RATs use to avoid suspicion
APK_GENERIC_LABELS = {"system service", "system", "update", "updater", "settings", "service",
                      "google service", "google services", "google play services",
                      "android system", "system update", "wifi", "security"}

# Low weights for APIs common in legit apps (reflection, loadLibrary) to limit false positives.
APK_BEHAVIORS = {
    "Dynamic Class Loading": {
        "pattern": r"Ldalvik/system/DexClassLoader;|Ldalvik/system/InMemoryDexClassLoader;|loadDex",
        "weight": 10,
    },
    "Command Execution": {"pattern": r"Ljava/lang/Runtime;->exec", "weight": 12},
    "Reflection": {"pattern": r"Ljava/lang/reflect/Method;->invoke", "weight": 2},
    "Native Code Load": {"pattern": r"Ljava/lang/System;->loadLibrary", "weight": 2},
    "SMS Interception": {"pattern": r"Landroid/telephony/SmsManager;", "weight": 10},
}

# Informational VirusTotal-style tags. 'contains-elf' and 'obfuscated' are computed in code
# (magic bytes, class-name ratio), not by regex.
APK_TAG_PATTERNS = {
    "reflection": r"Ljava/lang/reflect/Method;->invoke|Ljava/lang/Class;->forName",
    "sudo": r"\bsudo\b|/system/(?:x?bin)/su\b|/sbin/su\b|/su/bin/su|eu\.chainfire\.supersu|com\.topjohnwu\.magisk",
    "checks-gps": r"Landroid/location/LocationManager;|Landroid/location/LocationListener;",
    "telephony": r"Landroid/telephony/TelephonyManager;",
    "detect-debug-environment": r"Landroid/os/Debug;->(?:isDebuggerConnected|waitingForDebugger)|TracerPid|ro\.debuggable",
    "runtime-modules": r"Ldalvik/system/(?:DexClassLoader|InMemoryDexClassLoader);",
    "uses-sms": r"Landroid/telephony/SmsManager;",
}
# Tags that add a small score
APK_TAG_SCORES = {"obfuscated": 5, "sudo": 5, "mod-markers": 3}

# Permission/behavior combos typical of malware (banking trojans, SMS stealers, droppers).
# A combo matches when all listed perms/behaviors are present.
APK_PERM_COMBOS = [
    {"name": "Overlay + Accessibility (banking trojan pattern)",
     "perms": ["SYSTEM_ALERT_WINDOW", "BIND_ACCESSIBILITY_SERVICE"], "weight": 15},
    {"name": "Read + Send SMS (SMS stealer/spammer pattern)",
     "perms": ["READ_SMS", "SEND_SMS"], "weight": 10},
    {"name": "Package install + Dynamic loading (dropper pattern)",
     "perms": ["REQUEST_INSTALL_PACKAGES"], "behaviors": ["Dynamic Class Loading"], "weight": 10},
    {"name": "Notification listener + Internet (OTP theft from notifications)",
     "perms": ["BIND_NOTIFICATION_LISTENER_SERVICE", "INTERNET"], "weight": 10},
    {"name": "Accessibility + Device Admin (hard to uninstall, full control)",
     "perms": ["BIND_ACCESSIBILITY_SERVICE", "BIND_DEVICE_ADMIN"], "weight": 12},
    {"name": "Auto-start + Foreground service + Mic/Camera (surveillance pattern)",
     "perms": ["RECEIVE_BOOT_COMPLETED", "FOREGROUND_SERVICE"],
     "any_of": ["RECORD_AUDIO", "CAMERA"], "weight": 12},
    {"name": "Read SMS + Internet (possible OTP theft)",
     "perms": ["READ_SMS", "INTERNET"], "weight": 8},
]

# PUA/Riskware families (patchers, cheat tools): not malware. Matched by package/class/asset
# name patterns, so false positives are possible; labeled PUA, not malicious.
APK_FAMILIES = {
    "LuckyPatcher": {
        "kind": "pua", "label": "PUA.LuckyPatcher", "weight": 25,
        "strong": [
            r"com\.chelpus",
            r"lackypatch",
            r"luckypatcher",
            r"InAppBillingService\.(?:LUCK|LOCK|COIN|CLON|BINT|AVOID)",
        ],
    },
    "GameGuardian": {
        "kind": "pua", "label": "PUA.GameGuardian", "weight": 20,
        "strong": [r"catch_\.me_\.if_\.you_\.can_", r"GameGuardian"],
    },
}


# RAT/stealer/mod IOCs searched in DEX strings. Total score is capped.
APK_IOC_RULES = {
    "Telegram bot token": {
        "pattern": r"(?<!\d)\d{8,10}:[A-Za-z0-9_-]{35}(?![A-Za-z0-9_-])", "weight": 12},
    "Telegram bot API (possible exfiltration)": {
        "pattern": r"api\.telegram\.org/bot", "weight": 8},
    "Discord webhook (possible exfiltration)": {
        "pattern": r"discord(?:app)?\.com/api/webhooks/", "weight": 10},
    "Dynamic DNS / tunnel": {
        "pattern": r"\b[\w-]+(?:\.[\w-]+)*\.(?:duckdns\.org|no-ip\.(?:org|com|biz)|ddns\.net|"
                   r"hopto\.org|zapto\.org|servehttp\.com|serveo\.net|ngrok(?:-free)?\.(?:io|app|dev)|"
                   r"trycloudflare\.com)\b", "weight": 10},
    "URL with raw IP": {
        "pattern": r"https?://(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?(?:/|\b)", "weight": 5},
}
APK_IOC_CAP = 25

# Manifest-level combo: device-control permission + self-hiding traits (no launcher icon /
# generic label). Legit accessibility apps have an icon and a real name.
APK_HIDDEN_CONTROL = {
    "name": "Device control + self-hiding (no icon / generic label)",
    "needs_any": ["BIND_ACCESSIBILITY_SERVICE", "BIND_DEVICE_ADMIN"],
    "hiding_tags": ["no-launcher-icon", "generic-app-label"], "weight": 15,
}

# Common mod/crack markers. Low weight: a string alone is not proof.
APK_MOD_MARKER = r"(?i)\b(?:mod(?:ded)?\s+by|cracked\s+by|patched\s+by|premium\s+unlocked|license\s+bypass)\b"
