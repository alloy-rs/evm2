import unittest
from unittest.mock import patch

import utils


class PerfAvailabilityTests(unittest.TestCase):
    def test_unexecutable_perf_is_unavailable(self):
        for error in (FileNotFoundError(), PermissionError(), OSError("bad executable")):
            with self.subTest(error=type(error).__name__):
                with patch.object(utils.subprocess, "run", side_effect=error):
                    self.assertFalse(utils.perf_available())


if __name__ == "__main__":
    unittest.main()
