"""Summarize an audit log (JSON lines) into a short plain-text report."""
import json
from collections import Counter

BLOCKED = ("deny", "ask-denied")


def summarize(log_path, recent=5):
    entries, broken = [], 0
    with open(log_path, encoding="utf-8") as f:
        for line in f:
            if line.strip():
                try:
                    entries.append(json.loads(line))
                except json.JSONDecodeError:
                    broken += 1
    if not entries:
        return f"No entries in {log_path}."

    decisions = Counter(e["decision"] for e in entries)
    by_tool = Counter((e["tool"], e["decision"]) for e in entries)
    block_rules = Counter(e["rule"] for e in entries if e["decision"] in BLOCKED)
    blocked = [e for e in entries if e["decision"] in BLOCKED]
    errors = sum(1 for e in entries if "error" in e)

    out = [f"Audit report: {log_path}",
           f"{len(entries)} calls from {entries[0]['time']} to {entries[-1]['time']}"
           + (f" ({broken} unreadable lines skipped)" if broken else ""),
           "",
           "Decisions:"]
    out += [f"  {d:<13} {n}" for d, n in decisions.most_common()]
    out += ["", "By tool:"]
    tools = sorted({t for t, _ in by_tool})
    width = max(len(t) for t in tools)
    for t in tools:
        parts = ", ".join(f"{d} {n}" for (tt, d), n in sorted(by_tool.items()) if tt == t)
        out.append(f"  {t:<{width}}  {parts}")
    if block_rules:
        out += ["", "Rules that blocked calls:"]
        w = max(len(r) for r in block_rules)
        out += [f"  {r:<{w}}  {n}" for r, n in block_rules.most_common()]
        out += ["", f"Last {min(recent, len(blocked))} blocked calls:"]
        out += [f"  {e['time']}  {e['tool']} {json.dumps(e['args'])}  -> {e['rule']}"
                for e in blocked[-recent:]]
    if errors:
        out += ["", f"{errors} allowed calls raised an error inside the tool."]
    return "\n".join(out)
