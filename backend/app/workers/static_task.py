"""Isolated CLI for one passive, bounded static analysis."""

import json
import sys

from backend.app.workers.static_limits import restrict_parser


MAX_RESULT_SIZE = 1024 * 1024


def main() -> None:
    metadata = json.load(sys.stdin)
    task = sys.argv[1]
    if task in {"probe", "advanced", "private"}:
        try:
            restrict_parser()
        except (OSError, RuntimeError, ValueError):
            raise SystemExit(4) from None
    if task == "probe":
        from backend.app.services.advanced_static import component_readiness
        result = component_readiness(metadata["components"])
    elif task == "advanced":
        from backend.app.services.advanced_static import inspect_executable
        result = inspect_executable(sys.argv[2], metadata)
    else:
        from backend.app.services.static_analyzer import analyze_file
        result = analyze_file(sys.argv[2], **metadata, string_budget=128 * 1024)
    encoded = json.dumps(result, ensure_ascii=True).encode()
    if len(encoded) > MAX_RESULT_SIZE:
        raise SystemExit(3)
    sys.stdout.buffer.write(encoded)


if __name__ == "__main__":
    main()
