import tempfile
import unittest
from pathlib import Path

from bi_server_source.pgm.validation_engine.ingestion.file_ingestion import discover_files, IngestionError
from bi_server_source.pgm.validation_engine.ingestion.batch_processor import BatchProcessor


class FakeOrchestrator:
    def __init__(self):
        self.calls = []

    def validate_file(self, path, dataset_id=None):
        path = Path(path)
        self.calls.append(path.name)
        if path.name == "broken.csv":
            raise OSError("simulated read failure")
        return {"file_name": path.name, "status": "PASSED", "overall_action": "ALLOW"}


class FileIngestionBatchTests(unittest.TestCase):
    def test_discovery_is_sorted_filters_extensions_and_skips_hidden(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "b.csv").write_text("a\n1\n")
            (root / "a.CSV").write_text("a\n2\n")
            (root / "ignore.json").write_text("{}")
            (root / ".hidden.csv").write_text("a\n3\n")
            nested = root / "nested"
            nested.mkdir()
            (nested / "c.csv").write_text("a\n4\n")
            self.assertEqual([p.name for p in discover_files(root)], ["a.CSV", "b.csv", "c.csv"])

    def test_single_file_input_and_max_files(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            first = root / "one.csv"
            first.write_text("a\n1\n")
            self.assertEqual(discover_files(first), [first])
            (root / "two.csv").write_text("a\n2\n")
            self.assertEqual(len(discover_files(root, max_files=1)), 1)

    def test_invalid_path_fails_explicitly(self):
        with self.assertRaises(IngestionError):
            discover_files("/path/that/does/not/exist")

    def test_batch_detects_duplicates_and_continues_after_file_error(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "01.csv").write_text("a\n1\n")
            (root / "02.csv").write_text("a\n1\n")
            (root / "03.csv").write_text("a\n3\n")
            (root / "broken.csv").write_text("a\n4\n")
            fake = FakeOrchestrator()
            report = BatchProcessor(fake).process(root)
            self.assertEqual(report["files_discovered"], 4)
            self.assertEqual(report["summary"]["SKIPPED_DUPLICATE"], 1)
            self.assertEqual(report["summary"]["ERROR"], 1)
            self.assertEqual(fake.calls, ["01.csv", "03.csv", "broken.csv"])
            self.assertEqual(report["status"], "COMPLETED")

    def test_batch_rejects_invalid_orchestrator(self):
        with self.assertRaises(ValueError):
            BatchProcessor(object())


if __name__ == "__main__":
    unittest.main()
