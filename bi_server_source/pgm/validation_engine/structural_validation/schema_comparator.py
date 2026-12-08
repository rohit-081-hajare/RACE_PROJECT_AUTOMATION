"""
RACE Project Automation
Dynamic Schema Comparator
JIRA: RACEBI-1301

Responsibilities:
- Compare incoming schema profiles with approved schemas.
- Detect added and missing columns.
- Detect datatype changes.
- Detect column order changes.
- Detect column name changes.
- Detect duplicate columns.
- Support multiple worksheets.
- Apply schema comparison configuration.
- Generate standardized validation findings.

Scope:
Structural validation only.

Privacy:
No raw cell values are inspected or reported.
"""

from collections import Counter

try:
    from ..validation_contract import create_finding
except ImportError:
    from validation_contract import create_finding


COMPARISON_DEFAULTS = {
    "detect_new_columns": True,
    "detect_missing_columns": True,
    "detect_column_order_changes": True,
    "detect_datatype_changes": True,
    "detect_column_name_changes": True,
}


class SchemaComparisonError(Exception):
    """Raised when schema comparison inputs are invalid."""


def normalize_name(name):
    """Normalize a column name for case-insensitive comparison."""

    if not isinstance(name, str):
        return ""

    return " ".join(name.strip().casefold().split())


def _get_column_name(column):
    """Support standardized and legacy column metadata."""

    return column.get(
        "column_name",
        column.get("name")
    )


def _get_datatype(column):
    """Support standardized and legacy datatype metadata."""

    return str(
        column.get(
            "inferred_datatype",
            column.get("datatype", "UNKNOWN")
        )
    ).strip().upper()


def extract_columns(schema):
    """
    Extract normalized column metadata.

    Supports:
        Standardized profiler:
            column_name
            inferred_datatype
            column_position

        Legacy schema:
            name
            datatype

    Expected input:
        {
            "columns": [
                {
                    "column_name": "Employee_ID",
                    "inferred_datatype": "INTEGER",
                    "column_position": 1
                }
            ]
        }
    """

    if not isinstance(schema, dict):
        raise SchemaComparisonError(
            "Schema must be a dictionary."
        )

    columns = schema.get("columns", [])

    if not isinstance(columns, list):
        raise SchemaComparisonError(
            "Schema columns must be a list."
        )

    result = []

    for index, column in enumerate(columns, start=1):

        if not isinstance(column, dict):
            raise SchemaComparisonError(
                f"Invalid column definition at position {index}."
            )

        name = _get_column_name(column)

        if not isinstance(name, str) or not name.strip():
            raise SchemaComparisonError(
                f"Missing column name at position {index}."
            )

        position = column.get(
            "column_position",
            column.get("position", index)
        )

        if (
            isinstance(position, bool)
            or not isinstance(position, int)
            or position < 1
        ):
            raise SchemaComparisonError(
                f"Invalid column position at position {index}."
            )

        result.append({
            "column_name": name.strip(),
            "normalized_name": normalize_name(name),
            "datatype": _get_datatype(column),
            "position": position
        })

    return result


def _extract_worksheets(schema):
    """
    Extract worksheet schemas.

    Supports:
        Standardized file-level schema profile.
        Direct single-sheet schema.
    """

    if not isinstance(schema, dict):
        raise SchemaComparisonError(
            "Schema must be a dictionary."
        )

    worksheets = schema.get("worksheets")

    if worksheets is None:
        return {
            "__default__": {
                "columns": extract_columns(schema)
            }
        }

    if not isinstance(worksheets, list):
        raise SchemaComparisonError(
            "Worksheets must be a list."
        )

    result = {}

    for index, worksheet in enumerate(worksheets, start=1):

        if not isinstance(worksheet, dict):
            raise SchemaComparisonError(
                f"Invalid worksheet definition at position {index}."
            )

        sheet_name = worksheet.get(
            "sheet_name",
            f"Sheet{index}"
        )

        if not isinstance(sheet_name, str) or not sheet_name.strip():
            raise SchemaComparisonError(
                f"Invalid worksheet name at position {index}."
            )

        key = normalize_name(sheet_name)

        if key in result:
            raise SchemaComparisonError(
                f"Duplicate worksheet name: {sheet_name}."
            )

        result[key] = {
            "sheet_name": sheet_name,
            "columns": extract_columns(worksheet)
        }

    return result


def _validate_comparison_config(config):
    """Validate and normalize comparison configuration."""

    settings = COMPARISON_DEFAULTS.copy()

    if config is None:
        return settings

    if not isinstance(config, dict):
        raise SchemaComparisonError(
            "Comparison configuration must be a dictionary."
        )

    for key in settings:

        if key in config:

            value = config[key]

            if not isinstance(value, bool):
                raise SchemaComparisonError(
                    f"Configuration '{key}' must be boolean."
                )

            settings[key] = value

    return settings


def _compare_worksheet(
    expected_sheet,
    incoming_sheet,
    settings,
    sheet_name
):
    """Compare two worksheet schemas."""

    expected = expected_sheet["columns"]
    incoming = incoming_sheet["columns"]

    expected_names = [
        column["normalized_name"]
        for column in expected
    ]

    incoming_names = [
        column["normalized_name"]
        for column in incoming
    ]

    expected_counts = Counter(expected_names)
    incoming_counts = Counter(incoming_names)

    added_columns = []
    missing_columns = []
    datatype_changes = []
    reordered_columns = []
    duplicate_columns = []
    renamed_columns = []

    # Duplicate columns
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

    # Compare unique names.
    expected_map = {
        column["normalized_name"]: column
        for column in expected
        if column["normalized_name"]
    }

    incoming_map = {
        column["normalized_name"]: column
        for column in incoming
        if column["normalized_name"]
    }

    # Added columns
    if settings["detect_new_columns"]:

        for name, column in incoming_map.items():

            if name not in expected_map:
                added_columns.append(
                    column["column_name"]
                )

    # Missing columns
    if settings["detect_missing_columns"]:

        for name, column in expected_map.items():

            if name not in incoming_map:
                missing_columns.append(
                    column["column_name"]
                )

    # Datatype and order changes
    for name in expected_map.keys() & incoming_map.keys():

        old_column = expected_map[name]
        new_column = incoming_map[name]

        if (
            settings["detect_datatype_changes"]
            and old_column["datatype"] != new_column["datatype"]
        ):

            datatype_changes.append({
                "column": old_column["column_name"],
                "approved_type": old_column["datatype"],
                "incoming_type": new_column["datatype"]
            })

        if (
            settings["detect_column_order_changes"]
            and old_column["position"] != new_column["position"]
        ):

            reordered_columns.append({
                "column": old_column["column_name"],
                "approved_position": old_column["position"],
                "incoming_position": new_column["position"]
            })

    # Potential column renames:
    # A missing column and an added column at the same position
    # with different names may indicate a rename.
    if settings["detect_column_name_changes"]:

        for old_column in expected:

            if old_column["normalized_name"] in incoming_map:
                continue

            for new_column in incoming:

                if new_column["normalized_name"] in expected_map:
                    continue

                if (
                    old_column["position"]
                    == new_column["position"]
                ):

                    renamed_columns.append({
                        "approved_name": old_column["column_name"],
                        "incoming_name": new_column["column_name"],
                        "position": old_column["position"]
                    })

                    break

    return {
        "sheet_name": sheet_name,
        "expected_column_count": len(expected),
        "incoming_column_count": len(incoming),
        "added_columns": added_columns,
        "missing_columns": missing_columns,
        "datatype_changes": datatype_changes,
        "reordered_columns": reordered_columns,
        "duplicate_columns": duplicate_columns,
        "renamed_columns": renamed_columns
    }


def _build_findings(worksheet_results):
    """Convert comparison differences into standardized findings."""

    findings = []

    for result in worksheet_results:

        sheet_name = result["sheet_name"]

        finding_groups = [
            (
                "SCHEMA_NEW_COLUMNS",
                "new_columns",
                "New columns detected.",
                result["added_columns"]
            ),
            (
                "SCHEMA_MISSING_COLUMNS",
                "missing_columns",
                "Missing columns detected.",
                result["missing_columns"]
            ),
            (
                "SCHEMA_DATATYPE_CHANGED",
                "datatype_changed",
                "Datatype changes detected.",
                result["datatype_changes"]
            ),
            (
                "SCHEMA_COLUMN_ORDER_CHANGED",
                "column_order_changed",
                "Column order changes detected.",
                result["reordered_columns"]
            ),
            (
                "SCHEMA_DUPLICATE_COLUMNS",
                "duplicate_columns",
                "Duplicate columns detected.",
                result["duplicate_columns"]
            ),
            (
                "SCHEMA_COLUMN_NAME_CHANGED",
                "column_name_changed",
                "Potential column name changes detected.",
                result["renamed_columns"]
            )
        ]

        for code, finding_type, message, differences in finding_groups:

            if differences:

                findings.append(
                    create_finding(
                        code=code,
                        finding_type=finding_type,
                        message=message,
                        location={
                            "worksheet": sheet_name
                        },
                        metadata={
                            "count": len(differences),
                            "differences": differences
                        },
                        severity="WARNING"
                    )
                )

    return findings


def compare_schemas(
    expected_schema,
    incoming_schema,
    config=None
):
    """
    Compare approved and incoming schemas.

    Args:
        expected_schema:
            Approved schema or schema registry entry.

        incoming_schema:
            Output from SchemaProfiler.profile_file().

        config:
            schema_comparison configuration section.

    Returns:
        Standardized comparison result.
    """

    try:

        settings = _validate_comparison_config(config)

        expected_sheets = _extract_worksheets(
            expected_schema
        )

        incoming_sheets = _extract_worksheets(
            incoming_schema
        )

        worksheet_results = []

        expected_names = set(expected_sheets)
        incoming_names = set(incoming_sheets)

        missing_sheets = sorted(
            expected_names - incoming_names
        )

        added_sheets = sorted(
            incoming_names - expected_names
        )

        for sheet_key in sorted(
            expected_names & incoming_names
        ):

            expected_sheet = expected_sheets[sheet_key]
            incoming_sheet = incoming_sheets[sheet_key]

            sheet_name = incoming_sheet.get(
                "sheet_name",
                expected_sheet.get("sheet_name", sheet_key)
            )

            worksheet_results.append(
                _compare_worksheet(
                    expected_sheet,
                    incoming_sheet,
                    settings,
                    sheet_name
                )
            )

        findings = _build_findings(
            worksheet_results
        )

        if missing_sheets:

            findings.append(
                create_finding(
                    code="SCHEMA_MISSING_WORKSHEETS",
                    finding_type="missing_worksheets",
                    message="Approved worksheets are missing.",
                    metadata={
                        "worksheets": missing_sheets
                    },
                    severity="WARNING"
                )
            )

        if added_sheets:

            findings.append(
                create_finding(
                    code="SCHEMA_NEW_WORKSHEETS",
                    finding_type="new_worksheets",
                    message="New worksheets detected.",
                    metadata={
                        "worksheets": added_sheets
                    },
                    severity="WARNING"
                )
            )

        valid = not findings

        return {
            "comparison_status": (
                "PASSED" if valid else "REVIEW"
            ),
            "valid": valid,
            "worksheet_count_compared": len(
                worksheet_results
            ),
            "missing_worksheets": missing_sheets,
            "added_worksheets": added_sheets,
            "worksheet_results": worksheet_results,
            "findings": findings
        }

    except (SchemaComparisonError, TypeError, ValueError) as error:

        finding = create_finding(
            code="SCHEMA_COMPARISON_ERROR",
            finding_type="schema_comparison_error",
            message=(
                "Schema comparison could not be completed: "
                f"{type(error).__name__}."
            ),
            severity="ERROR"
        )

        return {
            "comparison_status": "ERROR",
            "valid": False,
            "worksheet_count_compared": 0,
            "missing_worksheets": [],
            "added_worksheets": [],
            "worksheet_results": [],
            "findings": [finding]
        }


# Backward-compatible function name.
def compare_schema(expected_schema, incoming_schema, config=None):
    return compare_schemas(
        expected_schema,
        incoming_schema,
        config
    )
