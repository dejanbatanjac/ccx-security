# Changelog

## 0.1.2 — 2026-11-29

- **What to change:** every BLOCK and REVIEW entry now explains in plain language what the
  finding means and which concrete change fixes it (`suggested_changes` in JSON).
- **Likely false alarms:** a high-risk match is dismissed, with its reason, when the code
  refuses the file, the name is only an item in a list, "amplitude" is not the analytics
  service, or the code turns telemetry off. ccx-security recognizes its own released code.
- A plugin that brings hooks is REVIEW (was BLOCK); each hook keeps its own verdict.
- `${CLAUDE_PLUGIN_ROOT}` is resolved in plugin hook commands, so the hook script is checked;
  a hook whose output enters Claude's context is marked as such.
- NETWORK recognizes more client libraries (`googleapiclient`, `aiohttp`, `boto3`, ...).
- The scan summary lists what to change and the likely false alarms first.
- **Action plan:** `scan --out report.md` also writes a short `action-plan.md` and
  `action-plan.json`: numbered, deduplicated steps that fix every BLOCK and REVIEW finding, each
  with why, files, the exact change and who does it (Claude or you); then the likely false
  alarms with reasons. `scan --brief` prints only the plan. The skill shows the plan and has a
  new `fix` command that makes the Claude-side edits one by one after confirmation.
- A telemetry word inside a plain-language text string is a likely false alarm.
- The cage passes arguments to the target: `cage script.sh -- ARG ...`. An existing file or
  folder among them is made visible to the target read-only (it would otherwise be hidden,
  e.g. under `/tmp` or HOME).

## 0.1.1 — 2026-11-29

- Fix: the cage now makes the target's folder visible wherever it is. A script under `/tmp`
  (masked inside the cage) was not found and the cage wrongly reported PASS.
- The cage report now shows the target's last error lines, so a target that failed to start
  is visible.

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
