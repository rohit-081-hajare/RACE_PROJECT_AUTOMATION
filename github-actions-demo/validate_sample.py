import csv
import sys
from pathlib import Path


def validate_csv(file_path):
    path = Path(file_path)

    print("=" * 50)
    print("RACE SAMPLE VALIDATION STARTED")
    print("=" * 50)

    if not path.exists():
        print(f"ERROR: File not found: {path}")
        return 1

    try:
        with path.open("r", newline="", encoding="utf-8") as file:
            reader = csv.DictReader(file)

            if not reader.fieldnames:
                print("ERROR: CSV headers are missing.")
                return 1

            rows = list(reader)

        print(f"File: {path.name}")
        print(f"Total records: {len(rows)}")
        print(f"Columns: {reader.fieldnames}")

        if not rows:
            print("ERROR: CSV contains no records.")
            return 1

        print("\nSTRUCTURAL CHECKS")

        if len(reader.fieldnames) != len(set(reader.fieldnames)):
            print("FAILED: Duplicate column names detected.")
            return 1

        print("PASSED: Headers are present.")
        print("PASSED: No duplicate column names.")

        print("\nVALIDATION RESULT: PASSED")
        print("=" * 50)

        return 0

    except (OSError, UnicodeError, csv.Error) as error:
        print(f"VALIDATION ERROR: {error}")
        return 1


if __name__ == "__main__":
    input_file = (
        sys.argv[1]
        if len(sys.argv) > 1
        else "github-actions-demo/sample_employee.csv"
    )

    sys.exit(validate_csv(input_file))
