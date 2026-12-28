# Guarded MCP Kit — Free Edition (MIT)

![Guarded MCP Kit Cover](./assets/cover.png)

Fail-closed `PreToolUse` hook starter for **Claude Code** covering **R1** (recursive force delete), **R2** (force/main push), and **R4** (secret file access), plus tests proving bad JSON and crashes block with exit code `2`.

## Quick Start
1. Copy `hooks/guard.py` and `hooks/rules.json` into `.claude/hooks/` inside your project.
2. Merge `claude/.claude/settings.json` into your project's `.claude/settings.json` *(on Windows, change `python3` to `python` if `python3` opens the Microsoft Store stub)*.
3. Run tests: `python -m unittest tests/test_free_guard.py -v`

## Tested Status (29 Dec 2026)
- Tested on **Windows 11, Python 3.12.10** (live Claude Code and macOS/Linux have not yet been run on this build machine).
- Hooks reduce common accidents and are **NOT** a sandbox.

## Want the Full Kit? ($19 Solo)
The **[Full Solo Kit on Gumroad](https://rajpatil31.gumroad.com/l/guarded-mcp-kit)** adds **R3 / R5 / R6 / R7**, Cursor / Grok Build `preToolUse` hooks + `.cursorignore`, backup/diff installer (`install.py` / `uninstall.py`), `doctor.py`, local Python MCP server (`MCPServer` with explicit `GUARD_ROOT`), Cloudflare policy Worker (`createMcpHandler`), checklists, `bypass_check.py`, and full automated tests.

### Full Kit Rules (R1–R7)
![Rules R1–R7 Blocked vs Allowed](./assets/rules-r1-r7.png)

### Verified Windows 11 Test Output
![Verified Test Output](./assets/verified-checks.png)

### Known Limits & Test Scope
![Known Limits and Test Scope](./assets/honest-limits.png)

*Independent software — not affiliated with or endorsed by Anthropic, Cursor, SpaceX, or Cloudflare, Inc.*
