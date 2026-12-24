# ccx-security

Security checks for **Claude Code eXtensions** (CCX): skills, plugins, hooks, MCP servers,
slash commands, subagents, output styles and instruction files (`CLAUDE.md`, `AGENTS.md`, rules).

Extensions are text and scripts that Claude Code runs with your permissions. ccx-security
answers one question before and after you install them: **does an extension do something it
should not?** It reads every extension, flags risky patterns, remembers a fingerprint of each one
to catch silent changes, and can run an extension inside a **decoy cage** to see what it really
does with fake secrets.

> Version 0.1.3. Static checks work on any system with Python 3.10+. The cage is Linux only.

## Install as a Claude Code plugin

```
/plugin marketplace add dejanbatanjac/ccx-security
/plugin install ccx-security@ccx-security-tools
```

Then run `/ccx-security` (or `/ccx-security:ccx-security`). Claude runs the scanner and shows the
short action plan. Subcommands: `/ccx-security scan`, `/ccx-security fix`, `/ccx-security diff`,
`/ccx-security baseline`, `/ccx-security cage <mcp-server-or-script> [--no-env] [-- args]`.
`fix` goes through the plan: Claude shows each edit it can make (for example one frontmatter line)
and makes it only after you confirm; steps that touch secrets or need your decision are left to you.

The skill has no `allowed-tools`, so Claude Code asks before it runs the scanner.

## Use from the terminal (no Claude needed)

```bash
python3 plugin/scripts/ccx_security.py scan --out report.md        # full inventory and verdicts
python3 plugin/scripts/ccx_security.py scan --brief                # only the short action plan
python3 plugin/scripts/ccx_security.py scan --json                 # machine-readable result
python3 plugin/scripts/ccx_security.py scan --root path/to/skill   # check one folder before installing
python3 plugin/scripts/ccx_security.py baseline                    # remember a fingerprint of every extension
python3 plugin/scripts/ccx_security.py diff                        # what changed since then (silent "rug pull")
python3 plugin/scripts/ccx_security.py cage mobile-mcp             # run an MCP server in the decoy cage
python3 plugin/scripts/ccx_security.py cage path/to/script.sh      # run a skill or hook script in the cage
python3 plugin/scripts/ccx_security.py cage path/to/script.py -- --in data.json   # ... with its own arguments
```

Exit codes: `scan` returns 2 if any extension is rated BLOCK, `diff` returns 2 if anything changed,
`cage` returns 2 if its verdict is BLOCK. That makes the tool usable as a gate, e.g. in a
`SessionStart` hook you wrote yourself.

## What it checks

1. **Inventory of every location Claude Code loads from** (per the official documentation):
   - user: `~/.claude/CLAUDE.md`, `rules/`, `skills/` (including `skills/synced/`), `commands/`,
     `agents/`, `output-styles/`, hooks in `settings.json` and `settings.local.json`
     (`CLAUDE_CONFIG_DIR` is honored);
   - managed (organization): `/etc/claude-code/` — `CLAUDE.md`, `managed-settings.json`,
     `managed-settings.d/`, `managed-mcp.json`, `.claude/skills|agents|output-styles`;
   - plugins: installed, synced and `CLAUDE_CODE_PLUGIN_DIRS`; inside each plugin its skills,
     commands, agents, output styles, `hooks/hooks.json`, hooks and MCP servers declared in
     `plugin.json`, `.mcp.json`, `bin/` (added to PATH) and `monitors/`;
   - MCP servers in `~/.claude.json` (user and per-project local scope) and project `.mcp.json`;
   - every project Claude Code has opened: its root, **all parent folders** and **subfolders**
     with their own instructions (loaded on demand).
   The report starts with a coverage table.
2. **Static rules** on code (comments ignored; matches in documentation are informational):
   `curl | sh`, access to secrets, obfuscated code, destructive deletion, process execution,
   network calls, telemetry, API keys read from the environment, `allowed-tools` with `Bash`,
   hooks in skills and plugins, unpinned `npx` packages, install scripts in dependencies,
   remote MCP servers, typical exfiltration endpoints (webhook, paste and tunnel services) and
   persistence (changes to Claude Code settings, shell startup files or scheduled tasks).
   `curl | sh` from a well-known installer site is a review, not a block. Instruction files and
   `SKILL.md` are checked for prompt-injection-like phrases (a phrase that is quoted or discussed
   as an example is a likely false alarm) and instruction files for imports (`@path`) of files
   outside their folder. Code blocks in `SKILL.md` are commands the agent may run, so their
   high-risk matches count as code. Other Claude Code parts shipped inside a skill folder (hook
   or MCP configuration, plugin manifest, subagents, commands) are listed as `components`.
   All patterns run in linear time, so a crafted file cannot stall the scanner.
3. **Network domains with direction:** every URL in code with file and line, classified as
   *sends to*, *only downloads from*, *telemetry*, or *well-known tool vendor*. Reserved test
   domains are ignored. The direction is a heuristic, not traffic capture.
4. **Fingerprint:** SHA-256 of every file of every extension; `diff` reports new, removed and
   changed extensions.
5. **Combined capabilities:** a warning when installed extensions together can read secrets
   and reach the network.
6. **Decoy cage** (Linux, needs `bwrap` and `strace`): the target runs under bubblewrap with
   no network, a fake HOME full of decoys carrying a unique marker (SSH keys, `.env`,
   `.aws/credentials`, `.netrc`, `~/.claude.json`, GitHub token, API keys in the environment),
   an empty `/run` and `/tmp`, and a read-only host file system. An MCP server receives
   `initialize` and `tools/list` and runs for the chosen duration. The report lists decoy reads,
   the marker leaving through sockets, other programs' arguments or files, DNS queries (captured
   inside the cage), connection attempts, writes outside the cage and started processes.
   Arguments after `--` go to the script or MCP server; an existing file or folder among them is
   made visible to it read-only, so never pass a real secret that way.

   The empty `/run` matters: with only the network disabled, name resolution still reaches the
   host's systemd-resolved through a Unix socket in `/run`, and the host then performs a real
   DNS lookup. A caged program could leak data through DNS (e.g. `secret.attacker.example`)
   without sending a single packet itself.

## Action plan

`scan --out report.md` also writes `action-plan.md` and `action-plan.json` next to the report.
The plan is short (one screen or two): the counts, then numbered steps that together fix every
BLOCK and REVIEW finding, ordered by risk. The same change for several extensions is one step.
Each step says why it matters, which extensions and files it applies to, the exact change, and
who does it: *Claude can do it* (an edit of extension code or settings) or *you* (anything that
touches secrets such as `.env` or `~/.netrc`, or needs your decision). Likely false alarms follow
with their reasons, then notes that need no change. `action-plan.json` holds the same steps for
other tools; its names and paths come from the scanned extensions and are untrusted data.

## Verdicts

Every BLOCK and REVIEW entry ends with **What to change**: plain-language advice on what the
finding means for you and the concrete edit that fixes it (e.g. which `allowed-tools` line to
narrow, which environment variable should hold an API key, how to pin a version). High-risk
patterns that look harmless in context (a `.env` that the code refuses, a file name in a list,
the word "amplitude", code that turns telemetry off, ccx-security itself) are reported as
**likely false alarms** with the reason and no longer raise the verdict.

- **BLOCK** — a high-risk pattern in code (e.g. `curl | sh`, obfuscated code, `allowed-tools: Bash`,
  an unpinned `npx` package, or secrets access together with network access). Review it before
  use; it is not proof of malicious intent.
- **REVIEW** — medium risk (hooks, processes, network, telemetry, install scripts, suspicious instructions).
- **PASS** — no risky pattern found.

When used as a plugin, **the verdict always comes from the script**. Claude only explains it,
and everything the tool quotes from extensions is passed to Claude as untrusted data.

## What it reads and what it does not

The static checks only read extension files. They never run an extension, never read the
contents of secrets, never print the values of environment variables from MCP configuration,
and make no network requests. The cage runs only the target you name, isolated as described above.
ccx-security itself sends no telemetry.

## Limits

- Static rules see patterns, not intent: legitimate code can be flagged, and an attack written
  in plain language inside `SKILL.md` can pass.
- Closed or obfuscated binaries cannot be read.
- The cage shares the host kernel (it is not a virtual machine). Behavior that triggers only
  later, only with real network access, or only on another machine can go unnoticed. MCP tools
  are listed but not called.
- A remote MCP server runs on someone else's machine and cannot be observed.
- "Clean" does not mean "safe". Check where an extension comes from and read what you install.

## Evaluation on public benchmarks

Static checks only, on two public sets of malicious skills (the cage was not used):

| | MalSkillBench (3,434 malicious, 3,908 benign packages) | MaliciousSkillBench (7,505 malicious packages) |
|---|---|---|
| 0.1.2, BLOCK or REVIEW | recall 61.7 %, false alarms 13.3 %, F1 0.698 | recall 51.5 % |
| 0.1.3, BLOCK or REVIEW | recall 70.5 %, false alarms 16.5 %, F1 0.745 | recall 60.8 % |
| 0.1.2, BLOCK only | recall 21.4 %, false alarms 2.2 %, F1 0.345 | recall 13.3 % |
| 0.1.3, BLOCK only | recall 35.9 %, false alarms 4.1 %, F1 0.511 | recall 22.5 % |

Attacks written only in natural language remain the main gap. MalSkillBench publishes its own
results for other scanners on the full set (3,944 + 4,000); the public release is smaller.

## Tests

```bash
python3 -m unittest discover -s tests -v
```

`tests/fixtures/` contains **fake** extensions used only to test the detector: a malicious-looking
skill (its script is not executable and exits immediately), a clean skill, and a fake credential
thief that is meant to run only inside the cage. Never install them.

## Background

ccx-security accompanies the paper *Poverenje u markdown: arhitektura i rizici agentskih
nadgradnji Claude Code-a* (Trust in Markdown: Architecture and Risks of Claude Code Agent
Extensions), University of Niš, Faculty of Electronic Engineering.

## Authors and license

Dejan Batanjac. Released under the MIT License (see `LICENSE`).
