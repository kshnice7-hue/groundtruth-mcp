import json
import subprocess
import sys
import unittest

import server


class TestOfflineTools(unittest.TestCase):
    def test_semver(self):
        self.assertEqual(server.semver_compare({"a": "1.2.3", "b": "1.10.0"})["newer"], "b")
        self.assertEqual(server.semver_compare({"a": "2.0.0", "b": "1.9.9"})["difference"], "major")
        self.assertEqual(server.semver_compare({"a": "1.0.0-alpha", "b": "1.0.0"})["newer"], "b")
        self.assertEqual(server.semver_compare({"a": "v1.0.0", "b": "1.0.0"})["newer"], "equal")

    def test_cron_weekday_morning(self):
        out = server.cron_next_runs({"expression": "30 9 * * 1-5", "timezone": "Asia/Seoul", "count": 3})
        self.assertEqual(len(out["next_runs"]), 3)
        for run in out["next_runs"]:
            self.assertIn("T09:30", run)

    def test_cron_invalid(self):
        with self.assertRaises(ValueError):
            server.cron_next_runs({"expression": "99 * * * *"})

    def test_convert_time(self):
        out = server.convert_time({"datetime": "2026-12-24 09:00",
                                   "from_timezone": "Asia/Seoul", "to_timezone": "UTC"})
        self.assertIn("2026-12-24T00:00", out["to"])

    def test_now(self):
        out = server.now_in_timezone({"timezone": "Asia/Seoul"})
        self.assertEqual(out["utc_offset"], "+0900")

    def test_private_guard(self):
        with self.assertRaises(ValueError):
            server.check_url({"url": "http://127.0.0.1:8000/"})

    def test_tools_list(self):
        names = [t["name"] for t in server.TOOLS]
        self.assertEqual(len(names), 8)
        self.assertEqual(set(names), set(server.HANDLERS))


class TestProtocol(unittest.TestCase):
    def test_stdio_roundtrip(self):
        reqs = "\n".join(json.dumps(r) for r in [
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
            {"jsonrpc": "2.0", "id": 3, "method": "tools/call",
             "params": {"name": "semver_compare", "arguments": {"a": "1.0.0", "b": "2.0.0"}}},
        ]) + "\n"
        proc = subprocess.run([sys.executable, "server.py"], input=reqs,
                              capture_output=True, text=True, timeout=30)
        lines = [json.loads(l) for l in proc.stdout.strip().splitlines()]
        self.assertEqual(lines[0]["result"]["serverInfo"]["name"], "groundtruth-mcp")
        self.assertEqual(len(lines[1]["result"]["tools"]), 8)
        self.assertIn('"newer": "b"', lines[2]["result"]["content"][0]["text"])


if __name__ == "__main__":
    unittest.main()
