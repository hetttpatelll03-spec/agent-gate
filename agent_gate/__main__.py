"""Command line: python -m agent_gate report [LOG] | demo [--interactive]"""
import argparse
import sys

from . import demo
from .report import summarize


def main(argv=None):
    parser = argparse.ArgumentParser(prog="gate", description="agent-gate tools")
    sub = parser.add_subparsers(dest="cmd", required=True)
    rep = sub.add_parser("report", help="summarize an audit log")
    rep.add_argument("log", nargs="?", default="audit.jsonl")
    dem = sub.add_parser("demo", help="replay a scripted agent session offline")
    dem.add_argument("--interactive", action="store_true", help="answer 'ask' prompts yourself")
    args = parser.parse_args(argv)
    if args.cmd == "report":
        try:
            print(summarize(args.log))
        except FileNotFoundError:
            sys.exit(f"No log file at {args.log}")
    else:
        demo.run(args.interactive)


if __name__ == "__main__":
    main()
