"""Wire agent-gate into a real Claude tool loop.

NOT run by the tests or the demo: it calls the paid Claude API.
Needs:  pip install anthropic   and the ANTHROPIC_API_KEY environment variable.
Run from the repo folder:  python examples/claude_loop.py "summarize notes.txt"
"""
import os
import sys

import anthropic

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from agent_gate import Gate, GateDenied  # noqa: E402
from agent_gate.demo import RULES, TOOLS  # noqa: E402  (fake tools: swap in real ones)


def schema(name, description, **props):
    return {"name": name, "description": description,
            "input_schema": {"type": "object", "required": list(props),
                             "properties": {k: {"type": "string", "description": v} for k, v in props.items()}}}


SCHEMAS = [
    schema("read_file", "Read a text file in the workspace.", path="file path"),
    schema("write_file", "Write a text file in the workspace.", path="file path", text="file contents"),
    schema("run_command", "Run a shell command.", command="the command"),
    schema("web_fetch", "Fetch a web page.", url="https URL"),
]


def run(prompt):
    client = anthropic.Anthropic()
    gate = Gate(TOOLS, RULES, "logs/claude_audit.jsonl")
    messages = [{"role": "user", "content": prompt}]
    while True:
        reply = client.messages.create(model="claude-sonnet-5-5", max_tokens=1024,
                                       tools=SCHEMAS, messages=messages)
        messages.append({"role": "assistant", "content": reply.content})
        if reply.stop_reason != "tool_use":
            return "".join(b.text for b in reply.content if b.type == "text")
        results = []
        for block in reply.content:
            if block.type != "tool_use":
                continue
            try:  # every tool call the model asks for goes through the gate
                content, is_error = str(gate.call(block.name, **block.input)), False
            except GateDenied as e:
                content, is_error = f"Blocked by agent-gate: {e}. Do not retry this.", True
            except Exception as e:
                content, is_error = f"Tool error: {type(e).__name__}: {e}", True
            results.append({"type": "tool_result", "tool_use_id": block.id,
                            "content": content, "is_error": is_error})
        messages.append({"role": "user", "content": results})


if __name__ == "__main__":
    print(run(" ".join(sys.argv[1:]) or "Read notes.txt and tell me what is in it."))
