"""TrustGate command line. Exit code 0 = allowed, 1 = denied, 2 = usage/input error."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import deps, drift, provenance, vulns


def _load_json(path: str) -> dict:
    return json.loads(Path(path).read_text())


def _load_jsonl_or_json(path: str) -> list[dict]:
    """cosign verify-attestation prints one JSON object per line."""
    text = Path(path).read_text().strip()
    if text.startswith("["):
        return json.loads(text)
    return [json.loads(l) for l in text.splitlines() if l.strip()]


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="trustgate", description=__doc__)
    ap.add_argument("--policy", default="policy.json", help="policy file (JSON)")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("provenance", help="evaluate verified SLSA provenance")
    p.add_argument("--attestation", required=True, help="output of cosign verify-attestation --output json")
    p.add_argument("--digest", required=True, help="image digest being released/deployed (sha256:...)")

    v = sub.add_parser("vulns", help="gate on a Grype report with optional OpenVEX")
    v.add_argument("--report", required=True)
    v.add_argument("--vex", action="append", default=[])

    dp = sub.add_parser("deps", help="check a requirements file")
    dp.add_argument("--requirements", required=True)

    dr = sub.add_parser("drift", help="compare running pods with verified digests")
    dr.add_argument("--pods", required=True, help="kubectl get pods -A -o json")
    dr.add_argument("--verified", required=True, help="file with one verified sha256 digest per line")

    args = ap.parse_args(argv)
    try:
        policy = _load_json(args.policy)
        if args.cmd == "provenance":
            envelopes = _load_jsonl_or_json(args.attestation)
            # Require at least one attestation that passes; report all evaluations.
            decisions = [provenance.evaluate(e, args.digest, policy) for e in envelopes] or []
            if not decisions:
                print(json.dumps({"check": "provenance", "allowed": False,
                                  "findings": [{"rule": "PROV-MISSING", "message": "no attestations"}]}, indent=2))
                return 1
            best = next((x for x in decisions if x.allowed), decisions[0])
            result = best
        elif args.cmd == "vulns":
            result = vulns.evaluate(_load_json(args.report), policy, [_load_json(x) for x in args.vex])
        elif args.cmd == "deps":
            result = deps.evaluate(Path(args.requirements).read_text(), policy)
        else:
            verified = set(Path(args.verified).read_text().split())
            result = drift.evaluate(_load_json(args.pods), verified, policy)
    except (OSError, json.JSONDecodeError) as exc:
        print(f"trustgate: input error: {exc}", file=sys.stderr)
        return 2

    print(json.dumps(result.to_dict(), indent=2))
    return 0 if result.allowed else 1


if __name__ == "__main__":
    sys.exit(main())
