#!/usr/bin/env python3
"""
Guarded MCP Kit — Fail-closed PreToolUse / Cursor-Grok Build hook guard.

Security contract:
- Fails CLOSED: malformed JSON, oversized input, missing/corrupt rules.json, or
  any unexpected exception prints the reason to stderr and exits with code 2.
- Claude Code: exit code 2 blocks the tool call and passes stderr to the agent.
- Cursor / Grok Build: supports beforeShellExecution, beforeReadFile, AND preToolUse
  with failClosed=true. Emits exit code 2 + stderr AND JSON containing both
  permission="deny" and hookSpecificOutput.permissionDecision="deny".
- Zero external dependencies (Python 3.10+ stdlib only).

Honest limit: pattern matching reduces accidental mistakes and is NOT a sandbox.
See THREAT-MODEL.md for bypasses (scripts, encoded commands, Grep on secret dirs).
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import re
import shlex
import subprocess
import sys
from typing import Any, Dict, Iterable, List, Tuple


DEFAULT_RULES_PATH = Path(__file__).resolve().parent / "rules.json"
MAX_STDIN_BYTES = 1_048_576  # 1 MiB safety cap
PROTECTED_BRANCHES = {"main", "master"}


def _load_rules(rules_path: Path | None = None) -> List[Dict[str, Any]]:
    path = rules_path or Path(os.environ.get("GUARDED_MCP_RULES") or DEFAULT_RULES_PATH)
    if not path.is_file():
        raise RuntimeError(f"Rules file missing: {path}")
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or not isinstance(data.get("rules"), list) or not data["rules"]:
        raise RuntimeError("Rules file is empty or invalid.")
    return data["rules"]


def _is_cursor_event(event: Dict[str, Any]) -> bool:
    ev_name = str(event.get("hook_event_name") or "")
    return bool(
        "cursor_version" in event
        or ev_name in {"beforeShellExecution", "beforeReadFile", "preToolUse", "afterFileEdit"}
        or ("command" in event and "tool_input" not in event)
    )


def _extract_fields(event: Dict[str, Any]) -> Tuple[str, str, str, str]:
    """Return (tool_name, command_text, path_text, cwd)."""
    tool_name = str(event.get("tool_name") or event.get("hook_event_name") or "")
    tool_input = event.get("tool_input") if isinstance(event.get("tool_input"), dict) else {}

    cmd_parts: List[str] = []
    path_parts: List[str] = []

    for key in ("command", "cmd", "script"):
        if event.get(key):
            cmd_parts.append(str(event[key]))
        if tool_input.get(key):
            cmd_parts.append(str(tool_input[key]))

    # Cover Read/Edit/Write/NotebookEdit/Glob/Grep/StrReplace/Delete/mcp__ tools
    for key in ("file_path", "path", "target_file", "notebook_path", "glob", "include"):
        if event.get(key):
            path_parts.append(str(event[key]))
        if tool_input.get(key):
            path_parts.append(str(tool_input[key]))

    # For Glob, `pattern` is a filename/path glob (e.g. ".env*"), NOT a file-content regex.
    if tool_name.lower() == "glob":
        for src in (event, tool_input):
            if src.get("pattern"):
                path_parts.append(str(src["pattern"]))

    for key in ("paths", "file_paths", "attachments"):
        for src in (event.get(key), tool_input.get(key)):
            if isinstance(src, list):
                for item in src:
                    if isinstance(item, str):
                        path_parts.append(item)
                    elif isinstance(item, dict) and item.get("file_path"):
                        path_parts.append(str(item["file_path"]))

    if isinstance(tool_input.get("args"), list):
        cmd_parts.extend(str(a) for a in tool_input["args"])

    # Determine cwd for optional git-branch lookup
    cwd = ""
    if event.get("cwd"):
        cwd = str(event["cwd"])
    elif isinstance(event.get("workspace_roots"), list) and event["workspace_roots"]:
        cwd = str(event["workspace_roots"][0])

    return tool_name, " ".join(cmd_parts), " ".join(path_parts), cwd


def _strip_safe_git_commit_message(cmd: str) -> str:
    """
    Prevent false positives like `git commit -m "remove rm -rf from docs"`.
    Only strips -m/--message values when the command is a SINGLE unchained git commit
    (no ;, &&, ||, |, newline, backtick, or $( substitution).
    """
    if re.search(r"[;&|\n`]|\$\(", cmd):
        return cmd
    if not re.match(r"^\s*git(?:\s+(?:-C\s+\S+|-c\s+\S+|--[a-z-]+(?:=\S+)?))*\s+commit\b", cmd, re.I):
        return cmd
    cleaned = re.sub(r"""(?:--message=|-m\s+)(?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*')""", "-m MSG", cmd)
    cleaned = re.sub(r"""--message\s+(?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*')""", "--message MSG", cleaned)
    return cleaned


def _check_implicit_git_push_branch(cmd: str, cwd: str) -> str | None:
    """
    For plain `git push` (or `git push origin`) with no explicit branch ref,
    ask git for the current branch and block if on main/master.
    Returns reason string if blocked, else None.
    """
    if re.search(r"[;&|\n`]|\$\(", cmd):
        return None
    m = re.match(r"^\s*git\b((?:\s+(?:-C\s+\S+|-c\s+\S+|--[a-z-]+(?:=\S+)?))*)\s+push\b(.*)$", cmd, re.I)
    if not m:
        return None
    global_flags = m.group(1) or ""
    rest = (m.group(2) or "").strip()

    try:
        tokens = shlex.split(rest, posix=(os.name != "nt"))
    except ValueError:
        tokens = rest.split()

    positionals = [t for t in tokens if not t.startswith("-")]
    # If caller specified an explicit branch refspec (e.g. `origin feature/login`), regex R2 handles main/master.
    if len(positionals) >= 2:
        return None

    target_dir = cwd or os.getcwd()
    c_match = re.search(r"-C\s+(\"[^\"]+\"|'[^']+'|\S+)", global_flags)
    if c_match:
        cand = c_match.group(1).strip("\"'")
        target_dir = str((Path(target_dir) / cand).resolve()) if not Path(cand).is_absolute() else cand

    try:
        proc = subprocess.run(
            ["git", "-C", target_dir, "rev-parse", "--abbrev-ref", "HEAD"],
            capture_output=True,
            text=True,
            timeout=2,
            check=False,
        )
        if proc.returncode == 0:
            branch = proc.stdout.strip()
            if branch in PROTECTED_BRANCHES:
                return f"R2 (force-or-main-push): Current branch is '{branch}'; direct push to {branch} is blocked."
    except Exception:
        # git not installed or not a repo — documented limit in THREAT-MODEL.md
        return None
    return None


def _iter_targets(rule: Dict[str, Any], command_text: str, path_text: str) -> Iterable[str]:
    targets = rule.get("targets") or ["command"]
    if "command" in targets and command_text:
        yield command_text
    if "path" in targets:
        if path_text:
            yield path_text
        if command_text:
            yield command_text


def _is_read_only_command(cmd: str) -> bool:
    return bool(re.match(r"^\s*(?:cat|type|head|tail|Get-Content|ls|dir|git\s+status|git\s+diff)\b", cmd, re.I))


def evaluate_event(
    event: Any,
    rules: List[Dict[str, Any]] | None = None,
) -> Tuple[bool, str | None, str | None]:
    if not isinstance(event, dict):
        raise ValueError("Hook event JSON must be an object.")

    active_rules = rules if rules is not None else _load_rules()
    tool_name, command_text, path_text, cwd = _extract_fields(event)
    norm_cmd = _strip_safe_git_commit_message(command_text.replace("\r\n", "\n"))
    norm_path = path_text.replace("\r\n", "\n")

    for rule in active_rules:
        if not rule.get("enabled", True):
            continue
        rule_id = str(rule.get("id") or "UNKNOWN")
        rule_name = str(rule.get("name") or "policy-rule")
        exempt_tools = set(rule.get("read_only_exempt_tools") or [])
        if rule_id == "R7" and tool_name in exempt_tools:
            continue

        patterns = rule.get("patterns") or []
        for target_text in _iter_targets(rule, norm_cmd, norm_path):
            if rule_id == "R7" and rule.get("allow_read_only_for_guard_files") and target_text == norm_cmd and _is_read_only_command(norm_cmd):
                continue
            for pat in patterns:
                if re.search(pat, target_text, re.IGNORECASE | re.MULTILINE):
                    return False, rule_id, f"{rule_id} ({rule_name}): {rule.get('description') or 'Blocked by policy.'}"

        if rule_id == "R2" and norm_cmd:
            branch_block = _check_implicit_git_push_branch(norm_cmd, cwd)
            if branch_block:
                return False, "R2", branch_block

    return True, None, None


def _emit_block(is_cursor: bool, message: str) -> None:
    print(f"Blocked by Guarded MCP Kit — {message}", file=sys.stderr)
    if is_cursor:
        reason = f"Blocked by Guarded MCP Kit: {message}"
        print(
            json.dumps(
                {
                    "permission": "deny",
                    "user_message": reason,
                    "agent_message": f"{reason} Do not retry without explicit human approval.",
                    "hookSpecificOutput": {
                        "hookEventName": "PreToolUse",
                        "permissionDecision": "deny",
                        "permissionDecisionReason": reason,
                    },
                }
            )
        )


def main() -> int:
    is_cursor = False
    try:
        raw_bytes = sys.stdin.buffer.read(MAX_STDIN_BYTES + 1)
        if len(raw_bytes) > MAX_STDIN_BYTES:
            raise ValueError("Hook payload exceeded 1 MiB safety limit.")
        raw_text = raw_bytes.decode("utf-8")
        if not raw_text.strip():
            raise ValueError("Empty hook stdin payload.")

        event = json.loads(raw_text)
        if not isinstance(event, dict):
            raise ValueError("Hook payload must be a JSON object.")
        is_cursor = _is_cursor_event(event)

        if os.environ.get("GUARDED_MCP_FORCE_FAIL") == "1":
            raise RuntimeError("Forced failure test active.")

        allowed, _rule_id, reason = evaluate_event(event)
        if not allowed:
            _emit_block(is_cursor, reason or "Blocked by guard rule.")
            return 2

        if is_cursor:
            print(
                json.dumps(
                    {
                        "permission": "allow",
                        "hookSpecificOutput": {
                            "hookEventName": "PreToolUse",
                            "permissionDecision": "allow",
                        },
                    }
                )
            )
        return 0
    except Exception as exc:
        _emit_block(is_cursor, f"Guard failed closed ({exc})")
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
