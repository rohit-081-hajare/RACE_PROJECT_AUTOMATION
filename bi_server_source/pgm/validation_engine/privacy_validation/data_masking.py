"""Mask sensitive values before they enter logs or reports."""

import re


class DataMasker:
    def __init__(self, privacy_config=None):
        root = (privacy_config or {}).get("privacy_validation", privacy_config or {})
        self.config = root.get("masking", {}) if isinstance(root, dict) else {}

    @staticmethod
    def _digits(value):
        return re.sub(r"\D", "", str(value))

    def mask(self, value, field_type="DEFAULT"):
        if value is None:
            return None
        text = str(value)
        if not self.config.get("enabled", True):
            return "[REDACTED]"
        methods = self.config.get("masking_methods", {})
        method = methods.get(str(field_type).upper(), methods.get("DEFAULT", {})).get("method", "FULL_MASK").upper()
        if method == "PARTIAL_MASK":
            field_type = field_type.upper()
            if field_type == "EMAIL" and "@" in text:
                local, domain = text.split("@", 1)
                return (local[:1] + "***@" + domain) if local else "***@" + domain
            if field_type == "PAN" and len(text) >= 4:
                return text[:2] + "*" * (len(text) - 4) + text[-2:]
            digits = self._digits(text)
            if len(digits) >= 4:
                return "*" * (len(digits) - 4) + digits[-4:]
            return "*" * len(text)
        return "[REDACTED]"

    def mask_finding(self, finding):
        """Return a safe copy; findings should never contain raw values."""
        safe = dict(finding)
        safe["location"] = dict(finding.get("location", {}))
        safe["metadata"] = dict(finding.get("metadata", {}))
        for key in ("value", "raw_value", "sample", "matched_text"):
            safe["metadata"].pop(key, None)
        return safe
