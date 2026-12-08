"""Mask sensitive values and sanitize findings before reporting."""

import re
from copy import deepcopy


class DataMasker:
    RAW_VALUE_KEYS = {"value", "raw_value", "sample", "matched_text", "cell_value", "raw_sample"}

    def __init__(self, privacy_config=None):
        root = (privacy_config or {}).get("privacy_validation", privacy_config or {})
        self.root = root if isinstance(root, dict) else {}
        self.config = self.root.get("masking", {})
        self.audit = self.root.get("audit", {})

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
        setting = methods.get(str(field_type).upper(), methods.get("DEFAULT", {}))
        method = str(setting.get("method", "FULL_MASK")).upper() if isinstance(setting, dict) else "FULL_MASK"
        if method != "PARTIAL_MASK":
            return "[REDACTED]"
        field_type = str(field_type).upper()
        if field_type == "EMAIL" and "@" in text:
            local, domain = text.split("@", 1)
            return (local[:1] + "***@" + domain) if local else "***@" + domain
        if field_type == "PAN" and len(text) >= 4:
            return text[:2] + "*" * (len(text) - 4) + text[-2:]
        digits = self._digits(text)
        if len(digits) >= 4:
            return "*" * (len(digits) - 4) + digits[-4:]
        return "*" * len(text)

    def sanitize(self, payload):
        """Recursively remove raw-value fields; return a detached safe object."""
        if isinstance(payload, dict):
            result = {}
            for key, value in payload.items():
                if str(key).lower() in self.RAW_VALUE_KEYS:
                    continue
                result[key] = self.sanitize(value)
            return result
        if isinstance(payload, list):
            return [self.sanitize(item) for item in payload]
        if isinstance(payload, tuple):
            return [self.sanitize(item) for item in payload]
        return payload

    def mask_finding(self, finding):
        """Return a safe copy suitable for logs and reports."""
        safe = self.sanitize(deepcopy(finding))
        if not isinstance(safe, dict):
            return {}
        if self.audit.get("store_raw_sensitive_values", False) is False:
            safe.pop("raw_value", None)
        return safe

    def mask_findings(self, findings):
        return [self.mask_finding(item) for item in (findings or [])]

    def sanitize_report(self, report):
        """Sanitize an entire report/stage tree before it leaves the engine."""
        return self.sanitize(report)
