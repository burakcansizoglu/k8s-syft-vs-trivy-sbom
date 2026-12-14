"""Control tests on disposable in-memory copies of our two SBOMs."""
import unittest
from verify import JINJA, MARKUP, read, report


class InventoryTests(unittest.TestCase):
    def setUp(self):
        self.data = read("syft.json")
        self.refs = {c.get("purl"): c["bom-ref"] for c in self.data["components"]}

    def test_missing_package(self):
        self.data["components"] = [c for c in self.data["components"] if c.get("purl") != MARKUP]
        with self.assertRaisesRegex(ValueError, "Missing runtime"):
            report(self.data)

    def test_empty_is_distinct_from_unknown(self):
        node, = [d for d in self.data["dependencies"] if d["ref"] == self.refs[JINJA]]
        node["dependsOn"] = []
        self.assertEqual(report(self.data)["jinja_link"], "empty")
        self.data["dependencies"].remove(node)
        self.assertEqual(report(self.data)["jinja_link"], "unknown")

    def test_build_dependency(self):
        self.data["components"].append({"type": "library", "name": "roman", "version": "5.3.post0",
                                        "purl": "pkg:pypi/roman@5.3.post0", "bom-ref": "test-control"})
        with self.assertRaisesRegex(ValueError, "Build-only"):
            report(self.data)

    def test_graph_after_import(self):
        for tool in ("syft", "trivy"):
            source = report(read(tool + ".json"))
            result = report(read(tool + ".return.json"))
            self.assertEqual(result, source)


if __name__ == "__main__":
    unittest.main(verbosity=2)
