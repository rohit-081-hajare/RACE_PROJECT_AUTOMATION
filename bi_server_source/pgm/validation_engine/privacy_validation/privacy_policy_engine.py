"""Apply classification and privacy enforcement policies to safe findings."""

from copy import deepcopy


class PrivacyPolicyEngine:
    """Resolve a deterministic, fail-closed action for each privacy finding."""

    PRECEDENCE = {"ALLOW": 0, "REVIEW": 1, "QUARANTINE": 2, "BLOCK": 3, "REJECT": 4}
    ACTION_MAP = {
        "ALLOW": "ALLOW",
        "ALLOW_WITH_POLICY": "ALLOW",
        "REVIEW": "REVIEW",
        "RESTRICTED_ACCESS": "REVIEW",
        "QUARANTINE": "QUARANTINE",
        "BLOCK": "BLOCK",
        "BLOCK_PENDING_APPROVAL": "BLOCK",
        "REJECT": "REJECT",
    }

    def __init__(self, privacy_config=None, classification_config=None):
        self.privacy = (privacy_config or {}).get("privacy_validation", privacy_config or {})
        self.classification = (classification_config or {}).get("classification_rules", classification_config or {})

    @classmethod
    def _action(cls, configured, default="REVIEW"):
        if isinstance(configured, dict):
            configured = configured.get("action", default)
        value = str(configured or default).upper()
        return cls.ACTION_MAP.get(value, "REVIEW")

    def _classification_action(self, classification):
        levels = self.classification.get("levels", {})
        level = levels.get(str(classification).upper(), {})
        processing = level.get("processing", "REVIEW") if isinstance(level, dict) else "REVIEW"
        return self._action(processing)

    def _resolve_action(self, finding):
        metadata = finding.get("metadata") or {}
        classification = str(metadata.get("classification", "REVIEW")).upper()
        finding_type = str(finding.get("type", "")).lower()
        enforcement = self.privacy.get("enforcement", {})
        failure = self.privacy.get("failure_handling", {})

        if finding_type == "privacy_scan_failed":
            return self._action(failure.get("privacy_engine_failure", "BLOCK"), "BLOCK")
        if finding_type == "privacy_classification_review" or classification in {"REVIEW", "UNKNOWN", ""}:
            return self._action(enforcement.get("unknown_sensitive_data", "REVIEW"))

        # Explicit approval is opt-in. Absence of an `approved` flag must not
        # be interpreted as an authorization decision.
        category = metadata.get("category")
        category_rule = self.classification.get("category_mapping", {}).get(category, {})
        explicitly_approved = isinstance(category_rule, dict) and category_rule.get("approved") is True
        if explicitly_approved:
            return self._action(enforcement.get("approved_sensitive_data", "ALLOW_WITH_POLICY"))

        # The classification policy is the source of truth for ordinary
        # processing restrictions; privacy enforcement handles explicit
        # unauthorized/restricted/unknown cases.
        action = self._classification_action(classification)
        if classification == "RESTRICTED":
            configured = enforcement.get("restricted_data", "BLOCK_PENDING_APPROVAL")
            return max((action, self._action(configured)), key=lambda x: self.PRECEDENCE[x])
        if classification == "CONFIDENTIAL" and action == "REVIEW":
            return action
        return action

    def evaluate(self, findings):
        evaluated = []
        for original in findings or []:
            finding = deepcopy(original)
            finding["action"] = self._resolve_action(finding)
            evaluated.append(finding)

        overall = max(
            (finding.get("action", "REVIEW") for finding in evaluated),
            key=lambda action: self.PRECEDENCE.get(action, self.PRECEDENCE["REVIEW"]),
            default="ALLOW",
        )
        return {
            "status": "PASSED" if overall == "ALLOW" else "REVIEW",
            "overall_action": overall,
            "findings": evaluated,
            "summary": {
                "total_findings": len(evaluated),
                "overall_action": overall,
                "actions": {action: sum(1 for f in evaluated if f.get("action") == action)
                            for action in self.PRECEDENCE},
            },
        }
