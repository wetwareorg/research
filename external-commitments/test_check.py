import unittest

import check

WEB = check.load_web()


class ExternalCommitmentsTest(unittest.TestCase):
    def test_cases(self):
        self.assertEqual(len(check.run(WEB)), 13)

    def test_disclaimer(self):
        check.check_disclaimer((check.FIXTURES / "DISCLAIMER").read_text())
        with self.assertRaises(check.Refusal):
            check.check_disclaimer("a web proves authorship")

    def test_read_needs_finality(self):
        ok = {"chain": "c", "block_height": 0, "block_hash": "00" * 32, "finalized": True}
        self.assertEqual(check.check_read(ok), ok)
        for bad in [{**ok, "finalized": "yes"}, {**ok, "block_height": True}, {**ok, "block_hash": "00"}, {**ok, "x": 1}]:
            with self.assertRaises(check.Refusal) as e:
                check.check_read(bad)
            self.assertEqual(e.exception.code, "unavailable")


if __name__ == "__main__":
    unittest.main()
