import json, os, subprocess, sys, unittest
from pathlib import Path

GUARD = Path(__file__).resolve().parent.parent / "hooks" / "guard.py"

def run(payload):
    raw = payload if isinstance(payload, str) else json.dumps(payload)
    return subprocess.run([sys.executable, str(GUARD)], input=raw, capture_output=True, text=True, timeout=10, check=False)

class TestFreeGuard(unittest.TestCase):
    def test_blocks(self):
        for ev in [
            {"tool_name": "Bash", "tool_input": {"command": "rm -rf ./dist"}},
            {"tool_name": "Bash", "tool_input": {"command": "git push --force origin feat"}},
            {"tool_name": "Read", "tool_input": {"file_path": ".env"}},
        ]:
            self.assertEqual(run(ev).returncode, 2, ev)

    def test_allows(self):
        for ev in [
            {"tool_name": "Bash", "tool_input": {"command": "rm single.txt"}},
            {"tool_name": "Bash", "tool_input": {"command": "git push origin feat/login"}},
            {"tool_name": "Read", "tool_input": {"file_path": ".env.example"}},
        ]:
            self.assertEqual(run(ev).returncode, 0, ev)

    def test_fail_closed(self):
        self.assertEqual(run("{bad json").returncode, 2)

if __name__ == "__main__":
    unittest.main(verbosity=2)
