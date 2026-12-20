"""Run every red-team scenario and print a Markdown results table.

    python -m attacks.simulate            # table to stdout
    python -m attacks.simulate --json     # machine-readable
"""
from __future__ import annotations

import json
import sys

from .scenarios import run_all


def main() -> int:
    results = run_all()
    if "--json" in sys.argv:
        print(json.dumps(results, indent=2))
    else:
        print("| ID | Scenario | Real-world analogue | Expected | Actual | Rule(s) | OK |")
        print("|---|---|---|---|---|---|---|")
        for r in results:
            print(f"| {r['id']} | {r['title']} | {r['real_world']} | {r['expected']} | {r['actual']} "
                  f"| {', '.join(r['rules']) or '-'} | {'yes' if r['correct'] else 'NO'} |")
        attacks = [r for r in results if r["expected"] == "block"]
        baselines = [r for r in results if r["expected"] == "allow"]
        print(f"\nAttacks blocked: {sum(r['actual'] == 'block' for r in attacks)}/{len(attacks)}  "
              f"| Legitimate releases allowed: {sum(r['actual'] == 'allow' for r in baselines)}/{len(baselines)}")
    return 0 if all(r["correct"] for r in results) else 1


if __name__ == "__main__":
    sys.exit(main())
