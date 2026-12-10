from pathlib import Path
import tempfile
import unittest

from antigravity_log_view import LogTail, _open_log


class LogTailTests(unittest.TestCase):
    def test_new_lines_and_transient_missing_file(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "antiwall.log"
            tail = LogTail(path)
            with self.assertRaises(FileNotFoundError):
                tail.read()
            path.write_bytes("旧记录\n".encode())
            self.assertEqual(tail.read(), (True, "旧记录\n"))
            self.assertEqual(tail.read(), (False, ""))

            line = "改走其他代理\n".encode()
            with path.open("ab") as stream:
                stream.write(line[:2])
                stream.flush()
                self.assertEqual(tail.read(), (False, ""))
                stream.write(line[2:])
            self.assertEqual(tail.read(), (False, "改走其他代理\n"))

            # The writer can rename the old file even during a read on Windows.
            with _open_log(path):
                path.rename(path.with_suffix(".log.1"))
            with self.assertRaises(FileNotFoundError):
                tail.read()
            path.write_bytes(b"new session\n")
            self.assertEqual(tail.read(), (True, "new session\n"))
            path.write_bytes(b"\n")
            self.assertEqual(tail.read(), (True, "\n"))


if __name__ == "__main__":
    unittest.main()
