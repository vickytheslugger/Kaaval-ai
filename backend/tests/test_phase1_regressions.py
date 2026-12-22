import importlib
import unittest


class TestPhase1BugRegressions(unittest.TestCase):
    def test_main_imports_cleanly_with_any_typing_and_escape_helper(self) -> None:
        mod = importlib.import_module("backend.app.main")
        self.assertTrue(hasattr(mod, "app"))
        self.assertTrue(hasattr(mod, "_escape_spreadsheet_cell"))
        self.assertEqual(mod._escape_spreadsheet_cell("=CMD()"), "'=CMD()")
        self.assertEqual(mod._escape_spreadsheet_cell(42), 42)


if __name__ == "__main__":
    unittest.main()
