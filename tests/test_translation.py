import unittest

from trust_layer.en import to_english


class TranslationTest(unittest.TestCase):
    def test_sensitive_tool_message_is_translated(self):
        report = (
            "- [MEDIUM] delete_file: نام ابزار دارای واژه‌ی حساس است: delete. "
            "Fix: شرح ابزار و پیاده‌سازی واقعی را بررسی کنید. "
            "Evidence: delete. Confidence: medium"
        )

        result = to_english(report)

        self.assertIn("tool name contains sensitive term: delete", result)
        self.assertIn(
            "review the tool description and actual implementation",
            result,
        )
        self.assertIn("Evidence: delete", result)
        self.assertNotIn("نام ابزار دارای واژه‌ی حساس است", result)
        self.assertNotIn("شرح ابزار و پیاده‌سازی واقعی را بررسی کنید", result)

    def test_existing_translation_still_works(self):
        result = to_english("یافته‌ها: 7")
        self.assertIn("Findings: 7", result)


if __name__ == "__main__":
    unittest.main()
