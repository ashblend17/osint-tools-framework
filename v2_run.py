from __future__ import annotations

import argparse
import json
from pathlib import Path

from v2.config import DEFAULT_SETTINGS
from v2.pipeline import run_pipeline


def main() -> None:
    parser = argparse.ArgumentParser(description="OSINT Threat Analysis Framework v2 runner")
    parser.add_argument("--text", type=str, help="Input text containing IoCs")
    parser.add_argument("--file", type=str, help="Input file path containing text to analyze")
    parser.add_argument("--json-out", type=str, help="Optional output JSON path")
    parser.add_argument("--offline", action="store_true", help="Use offline-only local heuristics")

    args = parser.parse_args()

    if not args.text and not args.file:
        raise SystemExit("Provide --text or --file")

    input_text = args.text
    if args.file:
        input_text = Path(args.file).read_text(encoding="utf-8")

    settings = DEFAULT_SETTINGS
    if args.offline:
        settings = type(settings)(
            db_path=settings.db_path,
            request_timeout_seconds=settings.request_timeout_seconds,
            alpha=settings.alpha,
            beta=settings.beta,
            malicious_threshold=settings.malicious_threshold,
            offline_mode=True,
        )

    result = run_pipeline(input_text or "", settings=settings)

    pretty = json.dumps(result, indent=2)
    if args.json_out:
        Path(args.json_out).write_text(pretty, encoding="utf-8")
    print(pretty)


if __name__ == "__main__":
    main()
