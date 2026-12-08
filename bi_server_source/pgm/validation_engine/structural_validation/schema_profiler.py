"""
Dynamic Schema Profiler
JIRA: RACEBI-1301

Responsibilities:
- Worksheet discovery
- Configurable and heuristic header detection
- Dynamic column discovery
- Datatype inference
- Sample-based null analysis
- Duplicate header detection
- Structural profiling

Supported formats:
- XLSX
- XLS
- CSV

Privacy:
- Raw cell values are never included in profiling reports.
"""

import csv
import json
import re

from pathlib import Path
from collections import Counter
from datetime import date, datetime
from decimal import Decimal, InvalidOperation
from itertools import chain


class SchemaProfiler:

    def __init__(
        self,
        sample_size=1000,
        header_scan_limit=20,
        header_row_number=None
    ):
        if sample_size <= 0:
            raise ValueError("sample_size must be positive.")

        if header_scan_limit <= 0:
            raise ValueError("header_scan_limit must be positive.")

        if header_row_number is not None and header_row_number <= 0:
            raise ValueError("header_row_number must be positive.")

        self.sample_size = sample_size
        self.header_scan_limit = header_scan_limit
        self.header_row_number = header_row_number

    # --------------------------------------------------
    # DATATYPE DETECTION
    # --------------------------------------------------

    @staticmethod
    def infer_datatype(value):

        if value is None:
            return "NULL"

        if isinstance(value, bool):
            return "BOOLEAN"

        if isinstance(value, datetime):
            return "DATETIME"

        if isinstance(value, date):
            return "DATE"

        if isinstance(value, int):
            return "INTEGER"

        if isinstance(value, float):
            return "DECIMAL"

        text = str(value).strip()

        if not text:
            return "NULL"

        if text.lower() in ("true", "false"):
            return "BOOLEAN"

        # Preserve identifiers containing leading zeroes.
        if re.fullmatch(r"0\d+", text):
            return "STRING"

        if re.fullmatch(r"\d{4}-\d{2}-\d{2}", text):
            return "DATE"

        if re.fullmatch(
            r"\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}.*",
            text
        ):
            return "DATETIME"

        try:
            int(text)
            return "INTEGER"
        except ValueError:
            pass

        try:
            Decimal(text)
            return "DECIMAL"
        except InvalidOperation:
            pass

        return "STRING"

    # --------------------------------------------------
    # HEADER DETECTION
    # --------------------------------------------------

    def detect_header_row(self, rows):

        if self.header_row_number is not None:
            index = self.header_row_number - 1

            if index >= len(rows):
                return None

            row = rows[index]

            if not any(
                value is not None and str(value).strip()
                for value in row
            ):
                return None

            return index

        candidates = []

        for index, row in enumerate(
            rows[:self.header_scan_limit]
        ):

            non_empty = [
                str(value).strip()
                for value in row
                if value is not None and str(value).strip()
            ]

            if not non_empty:
                continue

            text_count = sum(
                1 for value in non_empty
                if self.infer_datatype(value) == "STRING"
            )

            candidates.append({
                "row_number": index + 1,
                "non_empty": len(non_empty),
                "text_count": text_count
            })

        if not candidates:
            return None

        candidates.sort(
            key=lambda item: (
                item["text_count"],
                item["non_empty"]
            ),
            reverse=True
        )

        best = candidates[0]

        if best["non_empty"] < 2 or best["text_count"] == 0:
            return None

        return best["row_number"] - 1

    # --------------------------------------------------
    # HEADER NORMALIZATION
    # --------------------------------------------------

    @staticmethod
    def normalize_headers(header_row):

        headers = []
        duplicates = []

        counts = Counter(
            str(value).strip().casefold()
            for value in header_row
            if value is not None and str(value).strip()
        )

        seen = {}

        for index, value in enumerate(header_row):

            name = (
                str(value).strip()
                if value is not None
                else ""
            )

            if not name:
                name = f"__unnamed_column_{index + 1}"

            key = name.casefold()

            if counts[key] > 1:
                duplicates.append(name)

            seen[key] = seen.get(key, 0) + 1

            if seen[key] > 1:
                name = f"{name}__duplicate_{seen[key]}"

            headers.append(name)

        return headers, list(dict.fromkeys(duplicates))

    # --------------------------------------------------
    # COLUMN PROFILING
    # --------------------------------------------------

    def profile_columns(self, headers, data_rows):

        results = []

        for index, column_name in enumerate(headers):

            values = [
                row[index] if index < len(row) else None
                for row in data_rows
            ]

            types = Counter(
                self.infer_datatype(value)
                for value in values
            )

            non_null = sum(
                count
                for dtype, count in types.items()
                if dtype != "NULL"
            )

            null_count = types.get("NULL", 0)

            observed_types = {
                dtype: count
                for dtype, count in types.items()
                if dtype != "NULL"
            }

            if not observed_types:
                inferred_type = "UNKNOWN"

            elif len(observed_types) == 1:
                inferred_type = next(iter(observed_types))

            else:
                inferred_type = "MIXED"

            results.append({

                "column_position": index + 1,

                "column_name": column_name,

                "inferred_datatype": inferred_type,

                "datatype_distribution": dict(observed_types),

                "total_values_profiled": len(values),

                "non_null_count": non_null,

                "null_count": null_count,

                "null_percentage": round(
                    null_count / len(values) * 100, 2
                ) if values else 0,

                "is_empty_column": non_null == 0,

                "has_mixed_datatypes": len(observed_types) > 1

            })

        return results

    # --------------------------------------------------
    # STREAMING STRUCTURAL PROFILING
    # --------------------------------------------------

    def profile_sheet(self, sheet_name, rows):

        iterator = iter(rows)

        # Read only the bounded header-detection window.
        scan_rows = []

        for _ in range(self.header_scan_limit):
            try:
                scan_rows.append(next(iterator))
            except StopIteration:
                break

        if not scan_rows:
            return {
                "sheet_name": sheet_name,
                "status": "FAILED",
                "message": "Empty worksheet."
            }

        header_index = self.detect_header_row(scan_rows)

        if header_index is None:
            return {
                "sheet_name": sheet_name,
                "status": "FAILED",
                "message": "Unable to identify header row."
            }

        headers, duplicates = self.normalize_headers(
            scan_rows[header_index]
        )

        remaining_rows = chain(
            scan_rows[header_index + 1:],
            iterator
        )

        total_rows = 0
        sampled_rows = []

        # Stream through the data while retaining only the sample.
        for row in remaining_rows:

            if not any(
                value is not None and str(value).strip()
                for value in row
            ):
                continue

            total_rows += 1

            if len(sampled_rows) < self.sample_size:
                sampled_rows.append(row)

        columns = self.profile_columns(
            headers,
            sampled_rows
        )

        return {

            "sheet_name": sheet_name,

            "status": "PASSED",

            "header_row_number": header_index + 1,

            "total_columns": len(headers),

            "total_data_rows": total_rows,

            "rows_profiled": len(sampled_rows),

            "null_statistics_scope": "SAMPLED_ROWS",

            "duplicate_headers": duplicates,

            "has_duplicate_headers": bool(duplicates),

            "columns": columns

        }

    # --------------------------------------------------
    # CSV PROFILING
    # --------------------------------------------------

    def profile_csv(self, file_path):

        with open(
            file_path,
            "r",
            encoding="utf-8-sig",
            newline=""
        ) as file:

            sample = file.read(8192)
            file.seek(0)

            try:
                dialect = csv.Sniffer().sniff(
                    sample,
                    delimiters=",;\t|"
                )

                reader = csv.reader(file, dialect)

            except csv.Error:
                reader = csv.reader(file)

            return [
                self.profile_sheet(
                    Path(file_path).name,
                    reader
                )
            ]

    # --------------------------------------------------
    # XLSX PROFILING
    # --------------------------------------------------

    def profile_excel(self, file_path):

        import openpyxl

        workbook = openpyxl.load_workbook(
            file_path,
            read_only=True,
            data_only=True
        )

        results = []

        try:

            for worksheet in workbook.worksheets:

                rows = worksheet.iter_rows(
                    values_only=True
                )

                results.append(
                    self.profile_sheet(
                        worksheet.title,
                        rows
                    )
                )

        finally:
            workbook.close()

        return results

    # --------------------------------------------------
    # XLS PROFILING
    # --------------------------------------------------

    def profile_xls(self, file_path):

        import xlrd

        workbook = xlrd.open_workbook(
            file_path,
            on_demand=True
        )

        results = []

        try:

            for worksheet in workbook.sheets():

                rows = (
                    worksheet.row_values(index)
                    for index in range(worksheet.nrows)
                )

                results.append(
                    self.profile_sheet(
                        worksheet.name,
                        rows
                    )
                )

        finally:
            workbook.release_resources()

        return results

    # --------------------------------------------------
    # MAIN PROFILING ENGINE
    # --------------------------------------------------

    def profile_file(self, file_path):

        path = Path(file_path)

        extension = path.suffix.lower()

        report = {

            "file_name": path.name,

            "file_extension": extension,

            "status": "FAILED",

            "worksheets": []

        }

        if not path.exists() or not path.is_file():

            report["message"] = "File does not exist."

            return report

        try:

            if extension == ".xlsx":

                report["worksheets"] = self.profile_excel(path)

            elif extension == ".xls":

                report["worksheets"] = self.profile_xls(path)

            elif extension == ".csv":

                report["worksheets"] = self.profile_csv(path)

            else:

                report["message"] = "Unsupported file format."

                return report

            report["status"] = (
                "PASSED"
                if report["worksheets"]
                and all(
                    sheet["status"] == "PASSED"
                    for sheet in report["worksheets"]
                )
                else "FAILED"
            )

        except Exception as error:

            report["status"] = "FAILED"

            report["message"] = (
                f"Profiling failed: {type(error).__name__}"
            )

        return report


# ------------------------------------------------------
# MAIN EXECUTION
# ------------------------------------------------------

if __name__ == "__main__":

    import sys

    if len(sys.argv) != 2:

        print(
            "Usage: python schema_profiler.py <file_path>"
        )

        sys.exit(2)

    profiler = SchemaProfiler()

    result = profiler.profile_file(sys.argv[1])

    print(
        json.dumps(
            result,
            indent=4,
            default=str
        )
    )

    sys.exit(
        0 if result["status"] == "PASSED" else 1
    )
