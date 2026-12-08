"""Column-name and content-pattern detection for configured sensitive fields."""

import re


PATTERNS = {
    "PAN": re.compile(r"\b[A-Z]{5}[0-9]{4}[A-Z]\b", re.I),
    "AADHAAR": re.compile(r"(?<!\d)(?:\d{4}[ -]?){2}\d{4}(?!\d)"),
    "PASSPORT": re.compile(r"\b[A-Z][0-9]{7}\b", re.I),
    "VOTER_ID": re.compile(r"\b[A-Z]{3}[0-9]{7}\b", re.I),
    "DRIVING_LICENSE": re.compile(r"\b[A-Z]{2}[- ]?\d{2}[- ]?\d{4,7}[- ]?\d{5,7}\b", re.I),
    "EMAIL": re.compile(r"\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b", re.I),
    "MOBILE_NUMBER": re.compile(r"(?<!\d)(?:\+?91[- ]?)?[6-9]\d{9}(?!\d)"),
    "PHONE_NUMBER": re.compile(r"(?<!\d)(?:\+?\d{1,3}[- ]?)?[0-9][0-9 -]{7,}[0-9](?!\d)"),
    "IFSC": re.compile(r"\b[A-Z]{4}0[A-Z0-9]{6}\b", re.I),

    # UPI identifiers overlap syntactically with email addresses.
    # Content detection therefore uses known payment handles.
    "UPI_ID": re.compile(
        r"\b[A-Z0-9._-]{2,}@(OKAXIS|OKHDFCBANK|OKICICI|OKSBI|YBL|PAYTM|APL|IBL|AXL|UPI|BHIM|GPay|PHONEPE)\b",
        re.I,
    ),

    "CREDIT_CARD": re.compile(r"(?<!\d)(?:\d[ -]?){13,19}(?!\d)"),
    "DEBIT_CARD": re.compile(r"(?<!\d)(?:\d[ -]?){13,19}(?!\d)"),
    "BANK_ACCOUNT": re.compile(r"(?<!\d)\d{9,18}(?!\d)"),
}

COLUMN_ALIASES = {
    "PAN": ("pan", "pan_number", "permanent_account_number"),
    "AADHAAR": ("aadhaar", "aadhar", "uid", "uidai"),
    "PASSPORT": ("passport", "passport_number"),
    "VOTER_ID": ("voter_id", "epic"),
    "DRIVING_LICENSE": ("driving_license", "license_number", "dl_number"),
    "EMAIL": ("email", "email_id", "email_address", "e_mail"),
    "MOBILE_NUMBER": ("mobile", "mobile_number", "phone_mobile"),
    "PHONE_NUMBER": ("phone", "phone_number", "telephone"),
    "ADDRESS": ("address", "street", "postal_address"),
    "BANK_ACCOUNT": ("bank_account", "account_number", "bank_acct"),
    "IFSC": ("ifsc", "ifsc_code"),
    "UPI_ID": ("upi", "upi_id", "vpa"),
    "CREDIT_CARD": ("credit_card", "card_number", "cc_number"),
    "DEBIT_CARD": ("debit_card", "debit_card_number"),
    "SALARY": ("salary", "annual_ctc", "gross_pay", "compensation"),
    "ACCOUNT_BALANCE": ("account_balance", "balance_amount"),
    "DATE_OF_BIRTH": ("date_of_birth", "dob", "birth_date"),
    "AGE": ("age", "employee_age"),
    "EMPLOYEE_ID": ("employee_id", "emp_id", "staff_id"),
    "CUSTOMER_ID": ("customer_id", "cust_id", "client_id"),
}


class PIIDetector:
    def __init__(self, privacy_config=None):
        root = (privacy_config or {}).get(
            "privacy_validation", privacy_config or {}
        )
        self.config = root.get("detection", {}) if isinstance(root, dict) else {}
        self.categories = root.get("sensitive_categories", {}) if isinstance(root, dict) else {}
        self.minimum_confidence = float(
            self.config.get("minimum_detection_confidence", 0.85)
        )

    @staticmethod
    def normalize_column(name):
        return re.sub(
            r"[^a-z0-9]+", "_", str(name).strip().lower()
        ).strip("_")

    def enabled_field_types(self):
        result = {}

        for category, settings in self.categories.items():
            if not isinstance(settings, dict) or not settings.get("enabled", False):
                continue

            methods = {
                str(method).upper()
                for method in settings.get(
                    "detection_methods",
                    ("COLUMN_NAME", "PATTERN", "CONTENT"),
                )
            }

            for field_type in settings.get("fields", []):
                result[str(field_type).upper()] = {
                    "category": category,
                    "methods": methods,
                }

        return result

    def detect_column(self, column_name):
        normalized = self.normalize_column(column_name)

        for field_type, aliases in COLUMN_ALIASES.items():
            if (
                normalized in aliases
                or any(normalized.endswith("_" + alias) for alias in aliases)
            ):
                field_config = self.enabled_field_types().get(field_type)

                if field_config and "COLUMN_NAME" in field_config["methods"]:
                    return {
                        "field_type": field_type,
                        "category": field_config["category"],
                        "method": "COLUMN_NAME",
                        "confidence": 0.99,
                    }

        return None

    @staticmethod
    def _luhn_valid(value):
        digits = re.sub(r"\D", "", str(value))

        if not 13 <= len(digits) <= 19:
            return False

        total = 0
        parity = len(digits) % 2

        for index, char in enumerate(digits):
            number = int(char)

            if index % 2 == parity:
                number *= 2

                if number > 9:
                    number -= 9

            total += number

        return total % 10 == 0

    def detect_value(self, value, enabled_types=None, column_name=None):
        if value is None:
            return []

        text = str(value).strip()

        if not text:
            return []

        enabled_types = enabled_types or self.enabled_field_types()
        detections = []

        column_hit = (
            self.detect_column(column_name)
            if column_name is not None
            else None
        )

        contextual_type = (
            column_hit.get("field_type") if column_hit else None
        )

        for field_type, field_config in enabled_types.items():
            if isinstance(field_config, str):
                category = field_config
                methods = {"PATTERN", "CONTENT"}
            else:
                category = field_config["category"]
                methods = field_config["methods"]

            if "PATTERN" not in methods or "CONTENT" not in methods:
                continue

            if (
                field_type in {
                    "BANK_ACCOUNT",
                    "CREDIT_CARD",
                    "DEBIT_CARD",
                    "PHONE_NUMBER",
                }
                and contextual_type != field_type
            ):
                continue

            pattern = PATTERNS.get(field_type)
            matched = bool(pattern and pattern.search(text))

            if field_type == "UPI_ID" and contextual_type == "UPI_ID":
                matched = matched or bool(
                    re.fullmatch(
                        r"[A-Z0-9._-]{2,}@[A-Z0-9.-]{2,}",
                        text,
                        re.I,
                    )
                )

            if field_type in {"CREDIT_CARD", "DEBIT_CARD"}:
                matched = matched and self._luhn_valid(text)

            if matched:
                confidence = (
                    0.90
                    if field_type not in {
                        "CREDIT_CARD",
                        "DEBIT_CARD",
                        "BANK_ACCOUNT",
                    }
                    else 0.86
                )

                if confidence >= self.minimum_confidence:
                    detections.append({
                        "field_type": field_type,
                        "category": category,
                        "method": "PATTERN",
                        "confidence": confidence,
                    })

        return detections
