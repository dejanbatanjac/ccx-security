# ccx-security plugin

Security checks for Claude Code eXtensions (CCX): skills, plugins, hooks, MCP servers, slash
commands, subagents, output styles and instruction files such as `CLAUDE.md` and `AGENTS.md`.

Run `/ccx-security` to scan everything Claude Code can load. Claude runs the bundled scanner
(`scripts/ccx_security.py`, Python 3.10+ standard library only) and explains the result in plain
language. Other forms: `/ccx-security diff` (changes since the last `/ccx-security baseline`) and
`/ccx-security cage <mcp-server-or-script>` (runs the target in a decoy cage; Linux only, needs
`bwrap` and `strace`).

The verdict (BLOCK, REVIEW, PASS) always comes from the script; Claude only explains it. The
skill has no `allowed-tools`, so Claude Code asks before running the scanner. The scanner only
reads extension files, makes no network requests and sends no telemetry.

Because it is a security tool, its own source contains the patterns it looks for (paths such as
`~/.ssh`, decoy secrets in the cage). Other scanners may flag it for that reason.

Full documentation, tests and limits: see the repository README.
