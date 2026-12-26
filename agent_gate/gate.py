"""The gate: checks every tool call against rules.toml, asks or blocks, and logs it."""
import fnmatch
import json
import os
import queue
import re
import sys
import threading
import time
import tomllib
from collections import defaultdict
from datetime import datetime, timezone
from urllib.parse import urlsplit

DECISIONS = ("deny", "ask", "allow")  # also the order of precedence: deny wins
TOP_KEYS = {"workspace", "ask_timeout", "rule"}
PATH_KEYS = {"path_in", "path_not_in", "path_glob"}
ARG_KEYS = PATH_KEYS | {"command_regex", "domain_in", "domain_not_in"}
RULE_KEYS = ARG_KEYS | {"name", "tool", "decision", "arg", "max_calls", "per_seconds"}


class GateDenied(PermissionError):
    """Raised when the gate blocks a call (deny rule, default deny, or a 'no' to an ask)."""


# ---------- redaction ----------

SECRET_KEY = re.compile(r"pass|secret|token|api.?key|auth|cookie|credential|private", re.I)
SECRET_VALUE = re.compile(
    r"sk-[A-Za-z0-9_-]{16,}"            # OpenAI/Anthropic style keys
    r"|gh[pousr]_[A-Za-z0-9]{20,}"      # GitHub tokens
    r"|AKIA[0-9A-Z]{16}"                # AWS access key ids
    r"|xox[abprs]-[A-Za-z0-9-]{10,}"    # Slack tokens
    r"|(?i:bearer)\s+[A-Za-z0-9._~+/=-]{8,}"
    r"|-----BEGIN [A-Z ]*PRIVATE KEY-----"
)
SECRET_PAIR = re.compile(r"(?i)\b(password|passwd|pwd|secret|token|api[_-]?key)(\s*[=:]\s*)\S+")


def redact(value, key=""):
    """Copy of value with obvious secrets replaced by [REDACTED]."""
    if key and SECRET_KEY.search(key):
        return "[REDACTED]"
    if isinstance(value, dict):
        return {k: redact(v, str(k)) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [redact(v) for v in value]
    if isinstance(value, str):
        return SECRET_PAIR.sub(r"\1\2[REDACTED]", SECRET_VALUE.sub("[REDACTED]", value))
    return value


# ---------- paths and urls ----------

def _real(path):
    # realpath resolves "..", symlinks and junctions; normcase makes Windows compares case-blind
    return os.path.normcase(os.path.realpath(path))


def _inside(path, root):
    try:
        return os.path.commonpath([path, root]) == root
    except ValueError:  # different drives on Windows
        return False


def _host(url):
    parts = urlsplit(url)
    if parts.scheme.lower() not in ("http", "https"):
        return ""
    return (parts.hostname or "").rstrip(".")  # hostname is already lowercase


def _host_in(host, domains):
    return any(host == d or host.endswith("." + d) for d in domains)


# ---------- rules ----------

def load_rules(path):
    """Read and validate rules.toml. Typos raise, so a rule can never silently widen."""
    with open(path, "rb") as f:
        cfg = tomllib.load(f)
    bad = set(cfg) - TOP_KEYS
    if bad:
        raise ValueError(f"unknown top-level keys {sorted(bad)}")
    base = os.path.dirname(os.path.abspath(path))
    rules = []
    for i, raw in enumerate(cfg.get("rule", []), 1):
        rule = dict(raw)
        name = rule.setdefault("name", f"rule-{i}")
        bad = set(rule) - RULE_KEYS
        if bad:
            raise ValueError(f"rule {name}: unknown keys {sorted(bad)}")
        if rule.get("decision") not in DECISIONS:
            raise ValueError(f"rule {name}: decision must be one of {DECISIONS}")
        if ARG_KEYS & set(rule) and "arg" not in rule:
            raise ValueError(f"rule {name}: needs 'arg' to say which argument to check")
        if "per_seconds" in rule and "max_calls" not in rule:
            raise ValueError(f"rule {name}: per_seconds needs max_calls")
        tools = rule.get("tool", "*")
        rule["tool"] = [tools] if isinstance(tools, str) else list(tools)
        for key in ("path_in", "path_not_in"):
            if key in rule:
                rule[key] = [_real(os.path.join(base, p)) for p in rule[key]]
        if "command_regex" in rule:
            rule["command_regex"] = [re.compile(p, re.I) for p in rule["command_regex"]]
        for key in ("domain_in", "domain_not_in"):
            if key in rule:
                rule[key] = [d.lower().rstrip(".") for d in rule[key]]
        rules.append(rule)
    workspace = _real(os.path.join(base, cfg.get("workspace", ".")))
    return rules, workspace, float(cfg.get("ask_timeout", 30))


# ---------- asking a human ----------

_reader = None  # (thread, stdin, queue) of the latest read, which may still be waiting


def _read_line():
    """Queue that will receive the next line typed."""
    global _reader
    # A timed-out question leaves its thread waiting on stdin. Reuse it, or it would eat this answer.
    # If it already finished, its line was a late answer to the old question, so drop it.
    if _reader is None or not _reader[0].is_alive() or _reader[1] is not sys.stdin:
        stdin, answer = sys.stdin, queue.Queue()
        thread = threading.Thread(target=lambda: answer.put(stdin.readline()), daemon=True)
        _reader = (thread, stdin, answer)
        thread.start()
    return _reader[2]


def terminal_ask(tool, args, rule, timeout):
    """Ask y/n on the terminal. No answer within timeout means deny."""
    print(f"\n[agent-gate] {tool} {json.dumps(args, default=repr)} needs approval (rule: {rule})")
    print(f"Type y or n, then press Enter (denied in {timeout:g}s if no answer): ", end="", flush=True)
    try:
        reply = _read_line().get(timeout=timeout)
    except queue.Empty:
        print("\n[agent-gate] no answer, denied.")
        return False
    return reply.strip().lower() in ("y", "yes")


# ---------- the gate ----------

class Gate:
    def __init__(self, tools, rules_path, log_path, ask=terminal_ask, clock=time.monotonic):
        self.tools = dict(tools)
        self.rules, self.workspace, self.ask_timeout = load_rules(rules_path)
        self.log_path = log_path
        self.ask = ask
        self.clock = clock
        self._ran = defaultdict(list)  # tool name -> clock times it actually ran

    def resolve(self, path):
        """Where a tool path really points. Relative paths start in the workspace."""
        if "\x00" in path:
            raise ValueError("null byte in path")  # Windows realpath would quietly accept it
        return _real(os.path.join(self.workspace, path.replace("\\", "/")))

    def check(self, tool, args):
        """Return (decision, rule name) without running anything."""
        if tool not in self.tools:
            return "deny", "unknown-tool"
        try:
            hits = {}
            for rule in self.rules:
                if self._matches(rule, tool, args):
                    hits.setdefault(rule["decision"], rule["name"])
        except (ValueError, OSError, TypeError) as e:  # e.g. a null byte in a path
            return "deny", f"bad-argument: {type(e).__name__}"
        for decision in DECISIONS:
            if decision in hits:
                return decision, hits[decision]
        return "deny", "default-deny"

    def _matches(self, rule, tool, args):
        if not any(fnmatch.fnmatchcase(tool, t) for t in rule["tool"]):
            return False
        if "arg" in rule:
            value = args.get(rule["arg"])
            if not isinstance(value, str):
                return False  # missing argument: no allow can match, so it falls to deny
            if PATH_KEYS & rule.keys():
                path = self.resolve(value)
                if "path_in" in rule and not any(_inside(path, r) for r in rule["path_in"]):
                    return False
                if "path_not_in" in rule and any(_inside(path, r) for r in rule["path_not_in"]):
                    return False
                if "path_glob" in rule and not any(fnmatch.fnmatch(path, g) for g in rule["path_glob"]):
                    return False
            if "command_regex" in rule and not any(rx.search(value) for rx in rule["command_regex"]):
                return False
            if "domain_in" in rule and not _host_in(_host(value), rule["domain_in"]):
                return False
            if "domain_not_in" in rule and _host_in(_host(value), rule["domain_not_in"]):
                return False
        if "max_calls" in rule:
            now = self.clock()
            window = rule.get("per_seconds", 60)
            if sum(1 for t in self._ran[tool] if now - t < window) < rule["max_calls"]:
                return False
        return True

    def call(self, tool, /, **args):
        """Run a tool through the gate. Raises GateDenied when blocked."""
        start = time.perf_counter()
        decision, rule = self.check(tool, args)
        safe_args = redact(args)
        if decision == "ask":
            try:
                ok = self.ask(tool, safe_args, rule, self.ask_timeout)
            except Exception:
                ok = False
            decision = "ask-approved" if ok is True else "ask-denied"
        entry = {"time": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                 "tool": tool, "args": safe_args, "decision": decision, "rule": rule}
        if decision not in ("allow", "ask-approved"):
            entry["duration_ms"] = round((time.perf_counter() - start) * 1000, 2)
            self._log(entry)
            raise GateDenied(f"{tool} blocked ({rule})")
        self._ran[tool].append(self.clock())
        try:
            return self.tools[tool](**args)
        except Exception as e:
            entry["error"] = redact(f"{type(e).__name__}: {e}")
            raise
        finally:
            entry["duration_ms"] = round((time.perf_counter() - start) * 1000, 2)
            self._log(entry)

    def _log(self, entry):
        folder = os.path.dirname(os.path.abspath(self.log_path))
        os.makedirs(folder, exist_ok=True)
        with open(self.log_path, "a", encoding="utf-8") as f:
            f.write(json.dumps(entry, default=repr) + "\n")
