"""Isolated CLI for one passive, bounded static analysis."""

import json
import sys

from backend.app.services.static_analyzer import analyze_file


MAX_RESULT_SIZE = 1024 * 1024


def main() -> None:
    metadata = json.load(sys.stdin)
    result = analyze_file(sys.argv[1], **metadata, string_budget=128 * 1024)
    encoded = json.dumps(result, ensure_ascii=True).encode()
    if len(encoded) > MAX_RESULT_SIZE:
        raise SystemExit(3)
    sys.stdout.buffer.write(encoded)


if __name__ == "__main__":
    main()
