"""
Phishing Sentinel - Privacy Analyzer v1.0
"""

from __future__ import annotations
import re
from typing import Dict, List, Any


class PrivacyAnalyzer:
    PII_PATTERNS = {
        "phone": r"(?:\+?86[-\s]?)?1[3-9]\d{9}|(?:\d{3}[-.\s]?){2}\d{4}",
        "email": r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}",
        "id_card": r"\d{17}[\dXx]|\d{15}",
        "credit_card": r"\d{4}[-\s]?\d{4}[-\s]?\d{4}[-\s]?\d{4}",
    }
    SENSITIVE_KEYWORDS = ["password", "ssn", "social security", "bank account", "credit card"]
    CLOUD_THRESHOLD = 40

    def __init__(self):
        self.name = "PrivacyAnalyzer v1.0"

    def get_name(self):
        return self.name

    def analyze(self, parsed_email):
        full_text = parsed_email.get("full_text", "")
        detected_pii = []
        privacy_score = 0
        for pii_type, pattern in self.PII_PATTERNS.items():
            matches = re.findall(pattern, full_text, re.IGNORECASE)
            if matches:
                detected_pii.append({"type": pii_type, "count": len(matches)})
                privacy_score += len(matches) * 10
        text_lower = full_text.lower()
        found_keywords = [kw for kw in self.SENSITIVE_KEYWORDS if kw in text_lower]
        if found_keywords:
            detected_pii.append({"type": "sensitive_keywords", "count": len(found_keywords)})
            privacy_score += len(found_keywords) * 5
        privacy_score = min(100, privacy_score)
        if privacy_score >= 60:
            privacy_level = "high"
        elif privacy_score >= 30:
            privacy_level = "medium"
        else:
            privacy_level = "low"
        allow_cloud_api = privacy_score < self.CLOUD_THRESHOLD
        return {
            "privacy_score": privacy_score,
            "privacy_level": privacy_level,
            "allow_cloud_api": allow_cloud_api,
            "detected_pii": detected_pii,
        }


def analyze_privacy(parsed_email):
    return PrivacyAnalyzer().analyze(parsed_email)
