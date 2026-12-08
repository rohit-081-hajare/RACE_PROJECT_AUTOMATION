"""
Dynamic Schema Comparator

Compares incoming file metadata against an approved schema.
Does not hardcode column names or column counts.
"""

from collections import Counter


def normalize_name(name):
    """Normalize column names for comparison."""

    if name is None:
        return ""

    return " ".join(str(name).strip().casefold().split())


def extract_columns(schema):
    """
    Extract column metadata from a schema profile.

    Expected format:
    {
        "columns": [
            {"name": "Employee_ID", "datatype": "INTEGER"},
            {"name": "Email", "datatype": "STRING"}
        ]
    }
    """

    columns = schema.get("columns", [])

    if not isinstance(columns, list):
        raise ValueError("Schema columns must be a list.")

    result = []

    for position, column in enumerate(columns, start=1):
        if not isinstance(column, dict) or "name" not in column:
            raise ValueError(
                f"Invalid column definition at position {position}."
            )

        result.append({
            "name": str(column["name"]).strip(),
            "normalized_name": normalize_name(column["name"]),
            "datatype": str(
                column.get("datatype", "UNKNOWN")
            ).upper(),
            "position": position
        })

    return result


def compare_schemas(expected_schema, incoming_schema):
    """Compare approved and incoming schema structures."""

    expected = extract_columns(expected_schema)
    incoming = extract_columns(incoming_schema)

    expected_names = [c["normalized_name"] for c in expected]
    incoming_names = [c["normalized_name"] for c in incoming]

    expected_counts = Counter(expected_names)
    incoming_counts = Counter(incoming_names)

    issues = []
    added_columns = []
    missing_columns = []
    datatype_changes = []
    reordered_columns = []
    duplicate_columns = []

    for name, count in expected_counts.items():
        if name and count > 1:
            duplicate_columns.append({
                "column": name,
                "source": "approved_schema"
            })

    for name, count in incoming_counts.items():
        if name and count > 1:
            duplicate_columns.append({
                "column": name,
                "source": "incoming_schema"
            })

    expected_map = {
        c["normalized_name"]: c
        for c in expected
        if c["normalized_name"]
    }

    incoming_map = {
        c["normalized_name"]: c
        for c in incoming
        if c["normalized_name"]
    }

    for name, column in incoming_map.items():
        if name not in expected_map:
            added_columns.append(column["name"])

    for name, column in expected_map.items():
        if name not in incoming_map:
            missing_columns.append(column["name"])

    for name in expected_map.keys() & incoming_map.keys():
        old_type = expected_map[name]["datatype"]
        new_type = incoming_map[name]["datatype"]

        if old_type != new_type:
            datatype_changes.append({
                "column": expected_map[name]["name"],
                "approved_type": old_type,
                "incoming_type": new_type
            })

        old_position = expected_map[name]["position"]
        new_position = incoming_map[name]["position"]

        if old_position != new_position:
            reordered_columns.append({
                "column": expected_map[name]["name"],
                "approved_position": old_position,
                "incoming_position": new_position
            })

    if added_columns:
        issues.append("New columns detected.")

    if missing_columns:
        issues.append("Missing columns detected.")

    if datatype_changes:
        issues.append("Datatype changes detected.")

    if reordered_columns:
        issues.append("Column order changes detected.")

    if duplicate_columns:
        issues.append("Duplicate columns detected.")

    return {
        "valid": len(issues) == 0,
        "expected_column_count": len(expected),
        "incoming_column_count": len(incoming),
        "added_columns": added_columns,
        "missing_columns": missing_columns,
        "datatype_changes": datatype_changes,
        "reordered_columns": reordered_columns,
        "duplicate_columns": duplicate_columns,
        "issues": issues
    }
