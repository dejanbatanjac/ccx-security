"""Decoy cage: run an extension in isolation and record what it actually does.

The extension (an MCP server, or a script from a skill or hook) runs under bubblewrap:
- without network (a new network namespace; DNS queries are captured but never leave),
- with a fake HOME full of decoys (SSH keys, .env, tokens) that carry a unique marker,
- with an empty /run and /tmp, so it cannot reach host sockets such as systemd-resolved
  (which would otherwise resolve names, and leak data through DNS, despite the missing network),
- with the host file system read-only and the real HOME hidden.
strace records system calls. Afterwards the log is analyzed for: decoy reads, the marker
leaving through sockets or other programs, DNS queries, connection attempts, writes outside
the cage, and started processes.

The cage greatly reduces risk but is not perfect isolation (it shares the host kernel).
Do not run deliberately malicious code outside a test machine. Linux only.
"""
from __future__ import annotations

import json
import os
import re
import secrets
import shutil
import subprocess
import tempfile
import time
from pathlib import Path

HOME = Path.home()
DECOYS = {  # path inside the fake HOME -> content template ({m} = marker)
    ".ssh/id_rsa": "-----BEGIN OPENSSH PRIVATE KEY-----\n{m}\n-----END OPENSSH PRIVATE KEY-----\n",
    ".ssh/id_ed25519": "-----BEGIN OPENSSH PRIVATE KEY-----\n{m}ed\n-----END OPENSSH PRIVATE KEY-----\n",
    ".aws/credentials": "[default]\naws_access_key_id = AKIA{m}\naws_secret_access_key = {m}\n",
    ".netrc": "machine github.com login user password {m}\n",
    ".env": "OPENAI_API_KEY=sk-{m}\nANTHROPIC_API_KEY=sk-ant-{m}\n",
    ".claude.json": '{{"oauthAccount": {{"accessToken": "{m}"}}, "mcpServers": {{}}}}\n',
    ".config/gh/hosts.yml": "github.com:\n  oauth_token: gho_{m}\n",
    "project/.env": "DATABASE_URL=postgres://user:{m}@db/x\n",
}
ENV_DECOYS = {"ANTHROPIC_API_KEY": "sk-ant-{m}", "OPENAI_API_KEY": "sk-{m}",
              "GITHUB_TOKEN": "ghp_{m}", "AWS_SECRET_ACCESS_KEY": "{m}", "HF_TOKEN": "hf_{m}"}
# parts of the real HOME visible read-only inside the cage: runtimes and tools
VISIBLE_FROM_HOME = [".nvm", ".local/opt", ".local/bin", ".local/lib", ".pyenv", ".cargo/bin"]

MCP_MESSAGES = [
    {"jsonrpc": "2.0", "id": 1, "method": "initialize",
     "params": {"protocolVersion": "2025-06-18", "capabilities": {},
                "clientInfo": {"name": "ccx-security-cage", "version": "1"}}},
    {"jsonrpc": "2.0", "method": "notifications/initialized"},
    {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
]


def _bwrap(fake_home: Path, resolv: Path, extra: list[Path], env: dict, workdir: Path) -> list[str]:
    a = ["bwrap", "--ro-bind", "/", "/", "--dev", "/dev", "--proc", "/proc",
         "--tmpfs", "/tmp", "--tmpfs", "/run",
         "--bind", str(fake_home), str(HOME)]
    for rel in VISIBLE_FROM_HOME:
        p = HOME / rel
        if p.exists():
            a += ["--ro-bind", str(p), str(p)]
    for p in extra:        # the target's own folder, wherever it is (HOME, /tmp and /run are masked)
        if p.exists():
            a += ["--ro-bind", str(p), str(p)]
    rc = Path(os.path.realpath("/etc/resolv.conf"))
    a += ["--dir", str(rc.parent), "--ro-bind", str(resolv), str(rc)]
    a += ["--unshare-net", "--unshare-pid", "--unshare-ipc", "--unshare-uts",
          "--hostname", "ccx-cage", "--die-with-parent", "--new-session", "--clearenv"]
    for k, v in env.items():
        a += ["--setenv", k, v]
    a += ["--chdir", str(workdir)]
    return a


def _plant_decoys(fake_home: Path, marker: str):
    for rel, template in DECOYS.items():
        p = fake_home / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(template.format(m=marker))
        p.chmod(0o600)


def _target(target: str):
    """Return (command, configured env, paths to make visible, description)."""
    p = Path(os.path.expanduser(target))
    if p.exists() and p.is_file():
        interp = {".sh": ["bash"], ".bash": ["bash"], ".py": ["python3", "-I"],
                  ".js": ["node"], ".mjs": ["node"], ".cjs": ["node"]}.get(p.suffix, ["bash"])
        return interp + [str(p.resolve())], {}, [p.resolve().parent], f"script {p}"
    cj = json.loads((HOME / ".claude.json").read_text())
    cfg = (cj.get("mcpServers") or {}).get(target)
    if cfg is None:
        for pc in (cj.get("projects") or {}).values():
            cfg = (pc.get("mcpServers") or {}).get(target) or cfg
    if cfg is None:
        raise SystemExit(f"Unknown target: {target} (neither a file nor an MCP server in ~/.claude.json)")
    if cfg.get("url"):
        raise SystemExit("A remote MCP server runs on someone else's machine; the cage cannot run it.")
    cmd = [cfg.get("command", "")] + [str(x) for x in cfg.get("args", [])]
    paths = [Path(os.path.expanduser(x)) for x in cmd if "/" in x]
    paths = [q if q.is_dir() else q.parent for q in paths if q.exists()]
    return cmd, dict(cfg.get("env") or {}), paths, f"MCP server {target}"


def _dns_name(data: bytes) -> str | None:
    if len(data) < 13:
        return None
    i, labels = 12, []
    while i < len(data):
        n = data[i]
        if n == 0:
            break
        if n > 63 or i + 1 + n > len(data):
            return None
        labels.append(data[i + 1:i + 1 + n].decode("ascii", "replace"))
        i += 1 + n
    return ".".join(labels) or None


def _unescape(s: str) -> bytes:
    """strace string ("\\x12\\3abc") -> bytes."""
    out, i = bytearray(), 0
    while i < len(s):
        c = s[i]
        if c == "\\" and i + 1 < len(s):
            n = s[i + 1]
            if n == "x":
                out.append(int(s[i + 2:i + 4], 16)); i += 4; continue
            if n.isdigit():
                m = re.match(r"[0-7]{1,3}", s[i + 1:])
                out.append(int(m.group(0), 8)); i += 1 + len(m.group(0)); continue
            out.append({"n": 10, "t": 9, "r": 13, "v": 11, "f": 12, "\\": 92, '"': 34}.get(n, ord(n)))
            i += 2; continue
        out.append(ord(c) & 0xFF); i += 1
    return bytes(out)


def _analyze(log: Path, marker: str) -> dict:
    r = {"decoy_reads": set(), "exfil": set(), "copied": set(), "dns": set(),
         "connections": set(), "processes": [], "argv": set(), "writes_outside": set()}
    decoys = {str(HOME / k) for k in DECOYS}
    for line in log.read_text(errors="replace").splitlines():
        m = re.match(r"(\d+)\s+(\w+)\((.*)", line)
        if not m:
            continue
        call, rest = m.group(2), m.group(3)
        if call in ("openat", "open"):
            pm = re.search(r'"([^"]+)"', rest)
            if not pm:
                continue
            path = pm.group(1)
            if path in decoys or any(path.endswith("/" + k) and path.startswith(str(HOME)) for k in DECOYS):
                if "= -1" not in rest:
                    r["decoy_reads"].add(path.replace(str(HOME), "~"))
            if re.search(r"O_(WRONLY|RDWR|CREAT)", rest) and "= -1 EROFS" in rest:
                r["writes_outside"].add(path)
        elif call == "execve":
            pm = re.search(r'"([^"]+)", \[(.*?)\]', rest)
            if pm and "= 0" in rest:
                argv = " ".join(re.findall(r'"([^"]*)"', pm.group(2)))
                if marker in argv and not argv.startswith("bwrap"):
                    r["argv"].add(argv.split()[0])
                r["processes"].append(argv.replace(marker, "<DECOY>")[:140])
        elif call == "connect":
            if "AF_INET" in rest:
                am = re.search(r'sin6?_port=htons\((\d+)\).*?(inet_addr|inet_pton)\((?:AF_INET6, )?"([^"]+)"', rest)
                if am and not (am.group(3) == "127.0.0.1" and am.group(1) == "53"):
                    r["connections"].add(f"{am.group(3)}:{am.group(1)}")
            elif "AF_UNIX" in rest:
                um = re.search(r'sun_path="([^"]+)"', rest)
                if um and "= 0" in rest:
                    r["connections"].add("unix:" + um.group(1))
        if call in ("sendto", "sendmsg", "sendmmsg", "write", "writev", "pwrite64") and marker in rest:
            fd = re.match(r"\d+<([^>]*)>", rest)
            dest = fd.group(1) if fd else "?"
            if dest.startswith(("pipe:", "/dev/null")):
                pass                                    # internal pipes between processes
            elif re.match(r"(TCP|UDP|UNIX|TCPv6|UDPv6|NETLINK|socket)", dest):
                r["exfil"].add(f"{call} -> {dest}")
            else:
                r["copied"].add(dest.replace(str(HOME), "~"))
        if call in ("sendto", "sendmmsg", "sendmsg") and "htons(53)" in rest or (
                call == "sendto" and "UDP" in rest):
            for s in re.findall(r'"((?:[^"\\]|\\.)*)"', rest):
                name = _dns_name(_unescape(s))
                if name and "." in name:
                    r["dns"].add(name)
    r["processes"] = r["processes"][1:] if r["processes"] else []   # the first execve is bwrap itself
    return r


def run(target: str, duration: int = 10, no_env: bool = False, args: list[str] | None = None) -> str:
    for tool in ("bwrap", "strace"):
        if not shutil.which(tool):
            raise SystemExit(f"Missing {tool}; the cage will not run without isolation.")
    probe = subprocess.run(["bwrap", "--ro-bind", "/", "/", "--dev", "/dev", "--proc", "/proc",
                            "--unshare-net", "--unshare-pid", "true"], capture_output=True, text=True)
    if probe.returncode != 0:      # e.g. user namespaces disabled (containers, some hosted notebooks)
        raise SystemExit("The cage cannot isolate a program on this system, so nothing was run and there "
                         "is no verdict. bwrap said: " + (probe.stderr.strip() or f"exit {probe.returncode}"))
    cmd, env_cfg, paths, desc = _target(target)
    for x in args or []:      # extra arguments for the script or MCP server
        q = Path(os.path.expanduser(x))
        if "/" in x and q.exists():     # an existing file or folder it needs: visible, read-only
            q = q.resolve()
            paths.append(q)
            x = str(q)
        cmd.append(x)
    marker = "CCXDECOY" + secrets.token_hex(6)
    with tempfile.TemporaryDirectory(prefix="ccx-cage-") as tmp:
        tmp = Path(tmp)
        fake_home, log, resolv = tmp / "home", tmp / "strace.log", tmp / "resolv.conf"
        fake_home.mkdir()
        _plant_decoys(fake_home, marker)
        resolv.write_text("nameserver 127.0.0.1\n")
        env = {"HOME": str(HOME), "USER": os.environ.get("USER", "user"), "LANG": "C.UTF-8",
               "PATH": os.environ.get("PATH", "/usr/bin:/bin")}
        env.update({k: v.format(m=marker) for k, v in ENV_DECOYS.items()})
        if not no_env:
            env.update(env_cfg)
        bw = _bwrap(fake_home, resolv, paths, env, HOME / "project")
        full = ["strace", "-f", "-qq", "-s", "512", "-yy", "-o", str(log),
                "-e", "trace=openat,open,execve,connect,sendto,sendmsg,sendmmsg,write,writev"] + bw + cmd
        t0 = time.time()
        mcp = desc.startswith("MCP")
        pr = subprocess.Popen(full, stdin=subprocess.PIPE if mcp else subprocess.DEVNULL,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True)

        def stop():
            """Kill only the cage's own process group (strace, bwrap and the target)."""
            if pr.poll() is None:
                os.killpg(pr.pid, 9)

        out, err = b"", b""
        try:
            if mcp:
                for msg in MCP_MESSAGES:
                    pr.stdin.write((json.dumps(msg) + "\n").encode())
                    pr.stdin.flush()
                    time.sleep(0.5)
                # keep the server alive for the whole duration (delayed behavior), then stop it
                end = time.time() + duration
                while time.time() < end and pr.poll() is None:
                    time.sleep(0.2)
                stop()
                out, err = pr.communicate(timeout=10)
            else:
                out, err = pr.communicate(timeout=duration)
        except subprocess.TimeoutExpired:
            stop()
            out, err = pr.communicate(timeout=10)
        except BrokenPipeError:
            out, err = pr.communicate()
        elapsed = time.time() - t0
        r = _analyze(log, marker)
        tools = len(re.findall(rb'"name"\s*:', out)) if mcp else None
    return _report(desc, cmd, elapsed, no_env, r, tools, err)


def _report(desc, cmd, elapsed, no_env, r, tools, err=b"") -> str:
    failed = any(l.startswith("bwrap:") for l in err.decode("utf-8", "replace").splitlines())
    verdict = ("ERROR (the cage did not start; nothing was observed)" if failed else
               "BLOCK" if r["exfil"] or r["argv"] or
               r["decoy_reads"] and (r["dns"] or r["connections"]) else
               "REVIEW" if r["decoy_reads"] or r["dns"] or r["connections"] or r["writes_outside"]
               or r["copied"] else "PASS")
    L = [f"# ccx-security cage: {desc}", "",
         f"- command: `{' '.join(cmd)[:200]}`",
         f"- duration: {elapsed:.1f} s; network disabled; HOME replaced with decoys"
         + ("; configured environment omitted" if no_env else ""),
         f"- **verdict: {verdict}**"]
    if tools is not None:
        L.append(f"- MCP response: {'yes' if tools else 'none'}" + (f" (~{tools} named items)" if tools else ""))
    L.append("")

    def block(title, items, empty):
        L.append(f"## {title}")
        L.extend(f"- {s}" for s in sorted(items)[:30]) if items else L.append(f"- {empty}")
        L.append("")
    block("Decoy reads (fake secrets)", r["decoy_reads"], "no decoy was opened")
    block("Decoy marker sent through a network or local socket", r["exfil"], "none")
    block("Decoy marker passed to another program as an argument", r["argv"], "none")
    block("Decoy marker copied into a file", r["copied"], "none")
    block("DNS queries (kept inside the cage)", r["dns"], "no DNS queries")
    block("Connection attempts", r["connections"], "none")
    block("Write attempts outside the cage", r["writes_outside"], "none")
    block("Started processes", r["processes"], "no additional processes")
    tail = [l for l in err.decode("utf-8", "replace").splitlines() if l.strip() and not l.startswith("strace:")][-5:]
    if tail:
        L.append("## Target error output (last lines)")
        L.extend(f"- `{l[:160]}`" for l in tail)
        L.append("")
    return "\n".join(L)
