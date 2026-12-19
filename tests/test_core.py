import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from core import config, output


class TestOutput(unittest.TestCase):
    def test_render_rows_table_aligns_columns(self):
        rows = [{"name": "a", "score": 1.5}, {"name": "bb", "score": 22}]
        text = output.render_rows(rows)
        lines = text.splitlines()
        self.assertIn("name", lines[0])
        self.assertIn("score", lines[0])
        # value columns start at the same offset in every data row
        self.assertEqual(lines[2].index("1.5"), lines[3].index("22"))

    def test_render_rows_json_roundtrip(self):
        rows = [{"name": "a", "note": None}]
        parsed = json.loads(output.render_rows(rows, fmt="json"))
        self.assertEqual(parsed, rows)

    def test_render_rows_missing_keys_render_empty(self):
        text = output.render_rows([{"a": "x", "b": "y"}, {"a": "z"}], columns=["a", "b"])
        lines = text.splitlines()
        self.assertEqual(lines[3].strip(), "z")  # second row has no 'b' cell

    def test_render_rows_empty(self):
        self.assertEqual(output.render_rows([]), "(no results)")

    def test_render_record_table_and_json(self):
        record = {"algorithm": "sha256", "bits": 256}
        self.assertIn("sha256", output.render_record(record))
        self.assertEqual(json.loads(output.render_record(record, fmt="json")), record)

    def test_none_renders_empty_cell(self):
        self.assertEqual(output._cell(None), "")

    def test_fail_raises_system_exit(self):
        with self.assertRaises(SystemExit) as ctx:
            output.fail("boom")
        self.assertEqual(ctx.exception.code, 2)


class TestConfig(unittest.TestCase):
    def test_load_explicit_path(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "gravyard.toml"
            path.write_text('[crypto]\ndefault_wordlist = "/tmp/words.txt"\n')
            cfg = config.load_config(path=path, refresh=True)
            self.assertEqual(cfg["crypto"]["default_wordlist"], "/tmp/words.txt")

    def test_get_setting_reads_section(self):
        import os

        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "gravyard.toml"
            path.write_text('[crypto]\ndefault_wordlist = "/tmp/words.txt"\n')
            old = os.environ.get("GRAVYARD_CONFIG")
            os.environ["GRAVYARD_CONFIG"] = str(path)
            try:
                self.assertEqual(config.get_setting("crypto", "default_wordlist"), "/tmp/words.txt")
                self.assertEqual(config.get_setting("crypto", "missing", "fallback"), "fallback")
            finally:
                if old is None:
                    os.environ.pop("GRAVYARD_CONFIG", None)
                else:
                    os.environ["GRAVYARD_CONFIG"] = old
                config.load_config(refresh=True)  # drop the test config from the cache


if __name__ == "__main__":
    unittest.main()
