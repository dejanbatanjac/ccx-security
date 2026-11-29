# Changelog

## 0.1.0 — 2026-11-29

First version.

- Inventory of every location Claude Code loads extensions from (user, managed, plugins,
  MCP configuration, projects with parent folders and subfolders), with a coverage table.
- Static rules for code and instruction files; network domains with request direction.
- Fingerprint (`baseline`) and change detection (`diff`).
- Decoy cage (Linux): bubblewrap without network, fake HOME with decoys, empty `/run`,
  strace analysis.
- Claude Code plugin with the `/ccx-security` skill, which explains the result in plain language.
- Tests with fake fixtures (standard library `unittest`).
