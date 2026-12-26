"""Process bounded JSON events. Diagnostics carry only ordinal and reason."""
import argparse
import json
import sys
from pathlib import Path
from .core import MAX_BYTES, Policy, Rejected, shield_json


class Parser(argparse.ArgumentParser):
    def error(self, message):
        # argparse's default error echoes invalid arguments.
        self.exit(2, "finlogshield: invalid arguments\n")


def _diagnostic(ordinal, reason):
    print(json.dumps({"record": ordinal, "reason": reason}), file=sys.stderr)


def run(stream, stdout, policy, jsonl):
    rejected = False
    ordinal = 0
    while True:
        raw = stream.readline(MAX_BYTES + 1) if jsonl else stream.read(MAX_BYTES + 1)
        if not raw and jsonl:
            break
        ordinal += 1
        if len(raw) > MAX_BYTES:
            _diagnostic(ordinal, "size_limit")
            rejected = True
            if jsonl:
                # Discard remainder incrementally, never reinterpret fragments.
                while raw and not raw.endswith(b"\n"):
                    raw = stream.readline(MAX_BYTES + 1)
                continue
            break
        result = shield_json(raw, policy)
        if result.record is None:
            _diagnostic(ordinal, result.reason)
            rejected = True
        else:
            stdout.write(json.dumps(result.record, ensure_ascii=True, allow_nan=False, separators=(",", ":")) + "\n")
        if not jsonl:
            break
    return int(rejected)


def main(argv=None):
    p = Parser(description=__doc__, allow_abbrev=False)
    p.add_argument("--format", choices=("json", "jsonl"), default="jsonl")
    p.add_argument("--policy", metavar="FILE")
    p.add_argument("input", nargs="?", default="-", metavar="FILE")
    args = p.parse_args(argv)
    try:
        policy = Policy()
        if args.policy:
            with Path(args.policy).open("rb") as f:
                policy = Policy.from_json(f.read(MAX_BYTES+1))
        if args.input == "-":
            return run(sys.stdin.buffer, sys.stdout, policy, args.format == "jsonl")
        with Path(args.input).open("rb") as f:
            return run(f, sys.stdout, policy, args.format == "jsonl")
    except Rejected:
        _diagnostic(0, "invalid_policy")
        return 2
    except (OSError, UnicodeError, ValueError, RecursionError):
        _diagnostic(0, "io_or_configuration_error")
        return 2
