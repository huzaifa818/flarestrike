import unittest
from unittest.mock import MagicMock, patch

from core.runner import require_binary, run


class RunnerTests(unittest.TestCase):
    @patch("core.runner.subprocess.Popen")
    def test_uses_argument_vector_and_returns_output(self, mocked):
        proc = MagicMock()
        proc.communicate.return_value = ("ok", "")
        proc.returncode = 0
        mocked.return_value = proc
        self.assertEqual(run(["echo", "hello"], quiet=True), (0, "ok", ""))
        self.assertEqual(mocked.call_args.args[0], ["echo", "hello"])
        self.assertFalse(mocked.call_args.kwargs.get("shell", False))

    def test_missing_executable_returns_127(self):
        rc, _out, err = run(["flarestrike-no-such-tool-xyz"], quiet=True)
        self.assertEqual(rc, 127)
        self.assertIn("not found", err)

    def test_require_binary_raises_runtime_error_not_system_exit(self):
        with patch("core.runner.shutil.which", return_value=None):
            with self.assertRaises(RuntimeError) as ctx:
                require_binary("masscan")
        self.assertIn("apt install masscan", str(ctx.exception))

    def test_rejects_invalid_command(self):
        with self.assertRaises(ValueError):
            run([], quiet=True)
        with self.assertRaises(ValueError):
            run(["echo", 12], quiet=True)


if __name__ == "__main__":
    unittest.main()
