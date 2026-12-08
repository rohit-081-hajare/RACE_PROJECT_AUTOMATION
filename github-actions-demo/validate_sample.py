import csv
import sys
from pathlib import Path


def validate_csv(file_path):
    path = Path(file_path)

    print("=" * 55)
    print("RACE SAMPLE VALIDATION STARTED")
    print("=" * 55)

    if not path.exists():
        print(f"FAILED: File not found: {path}")
        return 1

    try:
        with path.open("r", newline="", encoding="utf-8-sig") as file:
            reader = csv.DictReader(file)

            if not reader.fieldnames:
                print("FAILED: CSV headers are missing.")
                return 1

            headers = reader.fieldnames
            rows = list(reader)

        print(f"File: {path}")
        print(f"Total records: {len(rows)}")
        print(f"Columns: {headers}")

        print("\nSTRUCTURAL VALIDATION")

        normalized_headers = [header.strip().lower() for header in headers]

        if any(not header for header in normalized_headers):
            print("FAILED: Empty column name detected.")
            return 1

        if len(normalized_headers) != len(set(normalized_headers)):
            print("FAILED: Duplicate column names detected.")
            return 1

        if not rows:
            print("FAILED: CSV contains no records.")
            return 1

        for row_number, row in enumerate(rows, start=2):
            if None in row:
                print(f"FAILED: Extra values detected at row {row_number}.")
                return 1

            if any(value is None for value in row.values()):
                print(f"FAILED: Missing values detected at row {row_number}.")
                return 1

        print("PASSED: Headers are present.")
        print("PASSED: Column names are unique.")
        print("PASSED: All records have consistent column counts.")

        print("\nVALIDATION RESULT: PASSED")
        print("=" * 55)

        return 0

    except (OSError, UnicodeError, csv.Error) as error:
        print(f"FAILED: CSV processing error: {error}")
        return 1


if __name__ == "__main__":
    input_file = (
        sys.argv[1]
        if len(sys.argv) > 1
        else "github-actions-demo/sample_employee.csv"
    )

    sys.exit(validate_csv(input_file))
