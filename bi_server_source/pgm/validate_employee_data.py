"""
RACE Project Automation
Employee Excel Data Validation

Project : RACE_PROJECT_AUTOMATION
JIRA    : RACEBI-1301
Purpose : Validate employee Excel data before RACE processing.
"""

from pathlib import Path
import sys
from openpyxl import load_workbook


# --------------------------------------------------
# CONFIGURATION
# --------------------------------------------------

PROJECT_ROOT = Path(__file__).resolve().parents[2]

INPUT_FILE = (
    PROJECT_ROOT
    / "bi_server_race_load"
    / "sample_employee_data.xlsx"
)

REQUIRED_COLUMNS = ["ID", "Name"]


# --------------------------------------------------
# VALIDATION ENGINE
# --------------------------------------------------

def validate_employee_data():

    errors = []
    warnings = []

    print("=" * 60)
    print("RACE EMPLOYEE DATA VALIDATION")
    print("=" * 60)

    # 1. Check file availability
    if not INPUT_FILE.exists():
        print(f"ERROR: Input file not found: {INPUT_FILE}")
        return False

    print(f"Input file: {INPUT_FILE.name}")

    # 2. Load Excel workbook
    try:
        workbook = load_workbook(
            filename=INPUT_FILE,
            read_only=True,
            data_only=True
        )

        worksheet = workbook.active

    except Exception as exc:
        print(f"ERROR: Unable to read Excel file: {exc}")
        return False

    # 3. Read column headers
    headers = [
        str(cell).strip()
        if cell is not None else ""
        for cell in next(worksheet.iter_rows(
            min_row=1,
            max_row=1,
            values_only=True
        ))
    ]

    header_map = {
        header.upper(): index
        for index, header in enumerate(headers)
    }

    missing_columns = [
        column for column in REQUIRED_COLUMNS
        if column.upper() not in header_map
    ]

    if missing_columns:
        errors.append(
            f"Missing mandatory columns: {missing_columns}"
        )

        workbook.close()

        for error in errors:
            print(f"ERROR: {error}")

        return False

    # 4. Validate records
    id_index = header_map["ID"]
    name_index = header_map["NAME"]

    processed_records = 0
    valid_records = 0
    invalid_records = 0

    employee_ids = set()

    for row_number, row in enumerate(
        worksheet.iter_rows(min_row=2, values_only=True),
        start=2
    ):

        if not any(value is not None for value in row):
            continue

        processed_records += 1
        record_errors = []

        employee_id = (
            row[id_index]
            if id_index < len(row) else None
        )

        employee_name = (
            row[name_index]
            if name_index < len(row) else None
        )

        # Mandatory ID validation
        if employee_id is None or str(employee_id).strip() == "":
            record_errors.append("Missing ID")

        # Mandatory Name validation
        if employee_name is None or str(employee_name).strip() == "":
            record_errors.append("Missing Name")

        # Duplicate ID validation
        if employee_id is not None:
            normalized_id = str(employee_id).strip()

            if normalized_id in employee_ids:
                record_errors.append("Duplicate ID")
            else:
                employee_ids.add(normalized_id)

        if record_errors:
            invalid_records += 1

            errors.append(
                f"Row {row_number}: {', '.join(record_errors)}"
            )

        else:
            valid_records += 1

    workbook.close()

    # 5. Generate validation summary
    print("\nVALIDATION SUMMARY")
    print("-" * 40)

    print(f"Total records : {processed_records}")
    print(f"Valid records : {valid_records}")
    print(f"Invalid records: {invalid_records}")

    if warnings:
        print(f"Warnings: {len(warnings)}")

    # 6. Final validation status
    print("\nVALIDATION RESULTS")
    print("-" * 40)

    if errors:
        for error in errors:
            print(f"FAILED: {error}")

        print("\nFINAL STATUS: FAILED")
        return False

    print("All employee records passed validation.")
    print("\nFINAL STATUS: PASSED")

    return True


# --------------------------------------------------
# MAIN EXECUTION
# --------------------------------------------------

if __name__ == "__main__":

    result = validate_employee_data()

    sys.exit(0 if result else 1)
