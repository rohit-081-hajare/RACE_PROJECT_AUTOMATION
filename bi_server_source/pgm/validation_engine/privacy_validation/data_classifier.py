"""Resolve data classifications from the project's YAML policy."""


class DataClassifier:
    def __init__(self, privacy_config=None, classification_config=None):
        self.privacy = (privacy_config or {}).get("privacy_validation", privacy_config or {})
        self.rules = (classification_config or {}).get("classification_rules", classification_config or {})

    def classify(self, category, field_type):
        mapping = self.rules.get("category_mapping", {})
        category_rule = mapping.get(category, {})
        # The two source YAMLs use different group names for employment data.
        # Resolve the field-level mapping first so their declared classifications
        # remain authoritative without silently changing either configuration.
        for candidate in mapping.values():
            if field_type in candidate.get("fields", []):
                category_rule = candidate
                break
        classification = str(category_rule.get("classification", "REVIEW")).upper()
        if classification not in {"PUBLIC", "INTERNAL", "CONFIDENTIAL", "RESTRICTED"}:
            return "REVIEW"
        return classification

    def classify_many(self, detections):
        order = [str(x).upper() for x in self.rules.get("classification_precedence", {}).get(
            "order", ["PUBLIC", "INTERNAL", "CONFIDENTIAL", "RESTRICTED"])]
        rank = {name: index for index, name in enumerate(order)}
        if not detections:
            return "INTERNAL"
        values = [self.classify(item["category"], item["field_type"]) for item in detections]
        if "REVIEW" in values:
            return "REVIEW"
        return max(values, key=lambda value: rank.get(value, -1))
