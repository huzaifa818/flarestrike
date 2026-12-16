import unittest
from unittest.mock import patch

from core.runner import run


class RunnerTests(unittest.TestCase):
    @patch("core.runner.subprocess.run")
    def test_uses_argument_vector_and_returns_output(self, mocked):
        mocked.return_value.returncode = 0
        mocked.return_value.stdout = "ok"
        mocked.return_value.stderr = ""
        self.assertEqual(run(["echo", "hello"], quiet=True), (0, "ok", ""))
        self.assertEqual(mocked.call_args.args[0], ["echo", "hello"])
        self.assertFalse(mocked.call_args.kwargs.get("shell", False))

    def test_rejects_invalid_command(self):
        with self.assertRaises(ValueError):
            run([], quiet=True)
        with self.assertRaises(ValueError):
            run(["echo", 12], quiet=True)


if __name__ == "__main__":
    unittest.main()
