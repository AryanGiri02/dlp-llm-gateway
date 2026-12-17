import importlib
import unittest


class PackageImportTest(unittest.TestCase):
    def test_import_dlp_gateway_succeeds(self):
        module = importlib.import_module("dlp_gateway")
        self.assertEqual("dlp_gateway", module.__name__)


if __name__ == "__main__":
    unittest.main()
