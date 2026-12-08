"""Apply configured privacy enforcement to sanitized detection findings."""

from copy import deepcopy

from ..validation_contract import create_finding


class PrivacyPolicyEngine:
    PRECEDENCE = {"ALLOW": 0, "REVIEW": 1, "QUARANTINE": 2, "BLOCK": 3, "REJECT": 4}

    def __init__(self, privacy_config=None, classification_config=None):
        self.privacy = (privacy_config or {}).get("privacy_validation", privacy_config or {})
        self.classification = (classification_config or {}).get("classification_rules", classification_config or {})

    @staticmethod
    def _action(configured):
        if isinstance(configured, dict):
            configured = configured.get("action", "REVIEW")
        value = str(configured or "REVIEW").upper()
        if value in {"ALLOW", "REVIEW", "QUARANTINE", "BLOCK", "REJECT"}:
            return value
        if value in {"BLOCK_PENDING_APPROVAL", "RESTRICTED_ACCESS"}:
            return "BLOCK"
        if value == "ALLOW_WITH_POLICY":
            return "ALLOW"
        return "REVIEW"

    def evaluate(self, findings):
        evaluated = []
        enforcement = self.privacy.get("enforcement", {})
        for original in findings:
            finding = deepcopy(original)
            metadata = finding.get("metadata", {})
            classification = str(metadata.get("classification", "REVIEW")).upper()
            category = metadata.get("category")
            category_map = self.classification.get("category_mapping", {}).get(category, {})
            approved = bool(category_map.get("approved", False))
            if finding.get("type") == "privacy_scan_failed":
                action = self._action(self.privacy.get("failure_handling", {}).get("privacy_engine_failure", "BLOCK"))
            elif classification == "REVIEW":
                action = self._action(enforcement.get("unknown_sensitive_data", "REVIEW"))
            elif classification == "RESTRICTED":
                action = self._action(enforcement.get("restricted_data", "BLOCK_PENDING_APPROVAL"))
            elif approved:
                action = self._action(enforcement.get("approved_sensitive_data", "ALLOW_WITH_POLICY"))
            else:
                action = self._action(enforcement.get("unauthorized_sensitive_data", "QUARANTINE"))
            finding["action"] = action
            evaluated.append(finding)
        overall = max((f.get("action", "ALLOW") for f in evaluated),
                      key=lambda item: self.PRECEDENCE.get(item, 0), default="ALLOW")
        return {"status": "PASSED" if overall == "ALLOW" else "REVIEW",
                "overall_action": overall, "findings": evaluated,
                "summary": {"total_findings": len(evaluated), "overall_action": overall}}
