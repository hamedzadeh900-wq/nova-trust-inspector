import os
import unittest

from trust_layer import inspector, reports

ROOT = os.path.join(os.path.dirname(__file__), "..", "examples")


def run(name):
    return inspector.inspect(inspector.load(os.path.join(ROOT, name)))


class InspectorTest(unittest.TestCase):
    def test_dangerous_tool(self):
        findings, assessed = run("tools.json")
        high = {f["category"] for f in findings if f["severity"] == "high"}
        self.assertEqual(high, {"safety", "permissions"})
        self.assertFalse([f for f in findings if f["target"] == "get_weather"])
        self.assertLessEqual(reports.score(findings, assessed)[0], 49)

    def test_config_and_secret_not_leaked(self):
        findings, assessed = run("config.json")
        report = reports.render("config.json", findings, assessed)
        self.assertIn("API_TOKEN", report)
        self.assertNotIn("fake-value-for-test", report)
        self.assertEqual(len(findings), 3)

    def test_behavior_is_never_claimed(self):
        self.assertIsNone(reports.score(*run("tools.json"))[1]["behavior"])


if __name__ == "__main__":
    unittest.main()
