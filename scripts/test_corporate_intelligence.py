import importlib.util
from pathlib import Path
import unittest

spec = importlib.util.spec_from_file_location("builder", Path(__file__).with_name("build-corporate-intelligence.py"))
builder = importlib.util.module_from_spec(spec)
spec.loader.exec_module(builder)


class CorporateBuilderTest(unittest.TestCase):
    def test_transitive_control_and_hosting(self):
        data = {
            "entities": [
                {"id": "cn", "jurisdiction": "CN", "source": "fixture"},
                {"id": "sg", "jurisdiction": "SG", "source": "fixture"},
                {"id": "de", "jurisdiction": "DE", "source": "fixture"},
                {"id": "other", "jurisdiction": "US", "source": "fixture"},
            ],
            "control": [
                {"parent": "cn", "child": "sg", "source": "fixture"},
                {"parent": "sg", "child": "de", "source": "fixture"},
            ],
            "resources": [
                {"entity": "de", "kind": "domains", "value": "api.example", "source": "fixture"},
                {"entity": "sg", "kind": "asn_prefixes", "asn": 64512,
                 "value": "192.0.2.0/24", "source": "fixture"},
                {"entity": "other", "kind": "domains", "value": "unrelated.example", "source": "fixture"},
            ],
        }
        result = builder.build(data)
        self.assertEqual(result["domains"], ["api.example"])
        self.assertEqual(result["asn_prefixes"], {"64512": ["192.0.2.0/24"]})
        self.assertNotIn("model", result)

    def test_model_does_not_modify_seeds(self):
        rows = [{"domain": f"example{i}.{'cn' if i % 2 else 'com'}",
                 "group": str(i), "label": i % 2, "source": "fixture"} for i in range(6)]
        model = builder.train(rows)
        self.assertEqual(len(model["weights"]), 8)
        self.assertGreater(model["weights"][3], 0)
        self.assertRaises(ValueError, builder.train, rows[:1])


if __name__ == "__main__":
    unittest.main()
