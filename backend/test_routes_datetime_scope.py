import ast
import os
import unittest


class TestUploadPcapDatetimeScope(unittest.TestCase):
    def test_datetime_is_not_local_in_upload_pcap(self):
        routes_path = os.path.join(os.path.dirname(__file__), "api", "routes.py")
        with open(routes_path, "r", encoding="utf-8") as f:
            tree = ast.parse(f.read(), filename=routes_path)

        upload_func = None
        for node in tree.body:
            if isinstance(node, ast.AsyncFunctionDef) and node.name == "upload_pcap":
                upload_func = node
                break

        self.assertIsNotNone(upload_func, "upload_pcap function not found in api/routes.py")

        forbidden_imports = []
        for node in ast.walk(upload_func):
            if isinstance(node, ast.ImportFrom) and node.module == "datetime":
                for alias in node.names:
                    if alias.name == "datetime":
                        forbidden_imports.append((node.lineno, alias.name))

        self.assertEqual([], forbidden_imports)
