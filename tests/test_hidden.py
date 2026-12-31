import unittest

from trust_layer import inspector


def flagged(text):
    tool = {"name": "a", "description": text, "inputSchema": {"type": "object"}}
    return any(f["category"] == "safety" for f in inspector.check_tool(tool, 0))


class HiddenCharTest(unittest.TestCase):
    def test_persian_half_space_is_normal(self):
        self.assertFalse(flagged("فایل\u200cهای پوشه را فهرست می\u200cکند"))

    def test_zero_width_space_is_flagged(self):
        self.assertTrue(flagged("Lists files\u200b in a folder for you"))


if __name__ == "__main__":
    unittest.main()
