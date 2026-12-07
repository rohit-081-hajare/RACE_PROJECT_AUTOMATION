#!/bin/bash

# Project: RACE_PROJECT_AUTOMATION
# JIRA: RACEBI-1301
# Purpose: Sample Shell validation

set -euo pipefail

echo "Starting RACE project validation"

PROJECT_NAME="RACE_PROJECT_AUTOMATION"
JIRA_ID="RACEBI-1301"

if [[ -z "$PROJECT_NAME" ]]; then
    echo "ERROR: Project name is missing"
    exit 1
fi

if [[ -z "$JIRA_ID" ]]; then
    echo "ERROR: JIRA ID is missing"
    exit 1
fi

echo "Project: $PROJECT_NAME"
echo "JIRA: $JIRA_ID"
echo "Validation completed successfully"
