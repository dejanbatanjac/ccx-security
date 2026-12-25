# Changelog

## 0.1.4 — 2026-12-24

- **A cage that cannot start no longer reports PASS.** Where user namespaces are not allowed
  (for example in hosted notebooks such as Google Colab), bwrap fails at once; 0.1.3 still
  printed "verdict: PASS" with nothing observed. The cage now checks first that bwrap can
  isolate a program and stops with a clear message if it cannot; a bwrap error during a run
  gives "verdict: ERROR" and exit code 3.

## 0.1.3 — 2026-12-24

Changes after an evaluation on two public benchmarks of malicious skills (MalSkillBench and
MaliciousSkillBench).

- **A crafted file can no longer stall the scanner.** Two patterns had quadratic run time: the
  removal of Python docstrings (an unclosed triple quote) and `^\s*` anchors (a file padded with
  100,000 empty lines). Docstrings, JavaScript block comments and fenced code blocks are now
  found in one linear pass, line numbers use a binary search, and at most 500 URLs per file are
  examined. One benchmark package stalled 0.1.2 for minutes; 0.1.3 checks it in 0.3 s.
- **`scan --root` on a skill folder reads only that folder.** 0.1.2 scanned every sibling of
  the folder and then kept one result.
- **Code blocks in `SKILL.md`** are commands the agent may run: their high-risk matches
  (`curl | sh`, secrets, obfuscation, destructive deletion, exfiltration endpoints) count as code.
- **Prompt injection in `SKILL.md`** is now checked (before, only instruction files, commands
  and subagents were); more phrases are recognized (hide from the user, silently send,
  disregard safety). A quoted phrase, or one on a line about attacks, is a likely false alarm.
- **Stolen secret sent with `curl`:** NETWORK recognizes `curl`/`wget` with a URL,
  `Invoke-WebRequest`, `nc` and more `requests` calls, so reading a secret and sending it is BLOCK.
- New rules: **EXFIL_ENDPOINT** (webhook, paste and tunnel services; BLOCK) and
  **PERSISTENCE** (Claude Code settings, shell startup files, cron, LaunchAgents; REVIEW).
- `curl | sh` from a well-known installer (uv, rustup, Docker, Homebrew, ...) is REVIEW, not BLOCK.
- **Components:** hook or MCP configuration, plugin manifest, subagents, commands and
  `CLAUDE.md` shipped inside a skill folder are listed in `details.components`.
- Benchmark results (static only, BLOCK or REVIEW): on MalSkillBench recall rose from 61.7 % to
  70.5 % and false alarms from 13.3 % to 16.5 % (F1 0.698 to 0.745); on MaliciousSkillBench
  recall rose from 51.5 % to 60.8 %.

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
