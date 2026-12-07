"""
Sample Python file for GitHub Actions validation.
Project: RACE_PROJECT_AUTOMATION
JIRA: RACEBI-1301
"""

def validate_data():
    records = [
        {"id": 1, "name": "Alice"},
        {"id": 2, "name": "Bob"},
        {"id": 3, "name": "Charlie"}
    ]

    if not records:
        raise ValueError("No records found")

    print(f"Successfully validated {len(records)} records")
    return True


if __name__ == "__main__":
    validate_data()
