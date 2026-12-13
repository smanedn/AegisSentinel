#!/usr/bin/env python3
"""Standalone self-diagnostic healthcheck runner for AegisSentinel."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from aegis.healthcheck import run_healthcheck  # noqa: E402


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Run AegisSentinel self-diagnostic healthcheck.")
    ap.add_argument("-c", "--config", help="Optional path to aegis.toml to validate")
    ap.add_argument("--json", action="store_true", help="Output JSON")
    args = ap.parse_args(argv)

    healthy, items = run_healthcheck(args.config)
    if args.json:
        print(
            json.dumps(
                {"healthy": healthy, "checks": [i.to_dict() for i in items]},
                indent=2,
            )
        )
    else:
        for item in items:
            tag = item.status.upper()
            print(f"[{tag:<4}] {item.name:<22} {item.detail}")
        print(f"\nOverall status: {'HEALTHY' if healthy else 'UNHEALTHY'}")
    return 0 if healthy else 1


if __name__ == "__main__":
    raise SystemExit(main())
