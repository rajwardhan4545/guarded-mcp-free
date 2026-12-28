# Guarded MCP Kit — Free Edition (MIT)

Fail-closed `PreToolUse` hook starter for **Claude Code** covering **R1** (recursive force delete), **R2** (force/main push), and **R4** (secret file access), plus tests proving bad JSON and crashes block with exit code `2`.

## Quick Start
1. Copy `hooks/guard.py` and `hooks/rules.json` into `.claude/hooks/` inside your project.
2. Merge `claude/.claude/settings.json` into your project's `.claude/settings.json` (on Windows, change `python3` to `python` if `python3` opens the Microsoft Store stub).
3. Run tests: `python -m unittest tests/test_free_guard.py -v`

## Tested Status (29 Dec 2026)
- Tested on Windows 11, Python 3.12.10. Live Claude Code and macOS/Linux have not yet been run on this build machine.
- Hooks reduce common accidents and are NOT a sandbox.

## Want More?
The **Full Solo Kit ($19)** adds **R3 / R5 / R6 / R7**, Cursor / Grok Build `preToolUse` hooks + `.cursorignore`, backup/diff installer (`install.py` / `uninstall.py`), `doctor.py`, local Python MCP server (`MCPServer` with explicit `GUARD_ROOT`), Cloudflare policy Worker (`createMcpHandler`), checklists, `bypass_check.py`, and full unit tests:
https://rajpatil31.gumroad.com/l/guarded-mcp-kit

*Independent software — not affiliated with or endorsed by Anthropic, Cursor, SpaceX, or Cloudflare, Inc.*
