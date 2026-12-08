# RACE_PROJECT_AUTOMATION

Automated structural and privacy validation foundation for RACE project files.

## Structural validation flow

The structural validation components are designed to run in this order:

1. `file_detector.py` identifies a supported file format and performs lightweight signature/content checks.
2. `file_integrity.py` validates container integrity, full text decoding, CSV record shape, and file-size limits.
3. `header_validator.py` locates and validates CSV/XLSX headers.
4. `schema_profiler.py` profiles tabular CSV/XLS/XLSX columns and inferred datatypes.
5. `schema_comparator.py` compares the profile with an approved schema registry entry.
6. `structural_policy_engine.py` maps standardized findings to `ALLOW`, `REVIEW`, or `REJECT`.
7. `validation_orchestrator.py` coordinates the stages, applies stop conditions, resolves approved registry entries, and returns one final contract result.

`validation_contract.py` defines the shared finding and result structures. `config_loader.py` loads the four YAML configuration files from `bi_server_config/`.

## Supported formats

The detector and integrity validator recognize:

- Tabular: `.csv`, `.xls`, `.xlsx`
- Source/text: `.py`, `.sas`, `.sql`, `.sh`, `.txt`
- Container: `.avro`

Header validation and schema profiling are tabular operations. Header validation currently supports CSV and XLSX; schema profiling supports CSV, XLS, and XLSX. Source files and Avro files receive file-level detection/integrity checks, not tabular schema profiling.

## Text encoding policy

Text-aware structural modules share one encoding policy:

- UTF-8, with or without BOM
- UTF-16 when identified by a BOM
- Windows-1252 as a legacy fallback

The complete file is checked by the integrity validator. CSV delimiter detection tolerates leading title/preamble records and uses a consistent field-count heuristic. Header validation and schema profiling share the same header-row detection algorithm and default scan limit of 20 records. The header scan limit is configurable in `structural_rules.yaml` under `structural_validation.header_validation.header_scan_limit`.

Raw data-cell values are not included in structural findings or schema profiles.

## Run the structural orchestrator

From the repository root:

```bash
python -m bi_server_source.pgm.validation_engine.validation_orchestrator bi_server_race_load/sample_employee_data.xlsx
```

The orchestrator validates all supported files. CSV/XLS/XLSX files proceed to tabular profiling; source/text/Avro files receive file-level checks only. When `schema_validation.schema_registry_required` is enabled, a dataset must have an `APPROVED` entry in `schema_registry.yaml`. A missing or pending entry produces `REVIEW`; the tool never silently registers or approves a schema.

### Approved schema registry entry format

Register a dataset only after its schema has been reviewed and approved. The `schema` value must use the same profile structure returned by `SchemaProfiler.profile_file()`:

```yaml
datasets:
  sample_employee_data:
    status: APPROVED
    schema:
      file_name: sample_employee_data.xlsx
      file_extension: .xlsx
      status: PASSED
      worksheet_count: 1
      worksheets:
        - sheet_name: Sheet
          status: PASSED
          header_row_number: 1
          total_columns: 2
          total_data_rows: 1
          rows_profiled: 1
          columns:
            - column_position: 1
              column_name: ID
              inferred_datatype: INTEGER
            - column_position: 2
              column_name: Name
              inferred_datatype: STRING
```

The sample entry above illustrates the required shape; it is not pre-approved or inserted into the live registry.

## Install dependencies

```bash
python -m pip install -r requirements.txt
```

## Run tests

From the repository root:

```bash
python -m unittest discover -s tests -v
```

## Current scope boundaries

This repository currently separates structural validation from privacy validation. Business-rule validation and reconciliation are outside the structural validation scope. Privacy validation is a separate implementation phase; the current orchestrator executes the structural pipeline only.

## Privacy validation

Privacy validation is integrated into `ValidationOrchestrator` after file detection
and integrity checks. It scans CSV, XLSX and XLS files across detected worksheets,
using the configured header-based and pattern-based rules in
`bi_server_config/privacy_rules.yaml` and classification mappings in
`bi_server_config/classification_rules.yaml`.

Implemented privacy components:

- `privacy_validation/pii_detector.py` — configured field-name and content-pattern detection.
- `privacy_validation/sensitive_data_detector.py` — worksheet/row/column scanning without retaining cell values.
- `privacy_validation/data_classifier.py` — field/category classification using YAML precedence.
- `privacy_validation/data_masking.py` — configured partial/full masking utility for any permitted value-bearing output.
- `privacy_validation/privacy_policy_engine.py` — enforcement actions from privacy configuration.

Privacy findings contain only category, field type, detection method, confidence,
classification and cell coordinates. Raw cell values are never added to findings.
Restricted classifications map to `BLOCK` (the contract representation of
`BLOCK_PENDING_APPROVAL`); unauthorized sensitive classifications map to
`QUARANTINE`; review conditions map to `REVIEW`. Structural and privacy actions
are combined using `REJECT > BLOCK > QUARANTINE > REVIEW > ALLOW`.

Run all tests from the repository root:

```powershell
python -m unittest discover -s tests -v
python -m compileall -q bi_server_source tests
```

Run integrated validation:

```powershell
python -m bi_server_source.pgm.validation_engine.validation_orchestrator bi_server_race_load/sample_employee_data.xlsx
```

Pattern-based detection is a screening control, not proof of identity or legal
compliance. Numeric patterns with high false-positive potential (bank account,
credit/debit card and generic phone number) require matching column context;
card patterns additionally require a Luhn checksum.
