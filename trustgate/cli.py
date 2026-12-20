"""TrustGate command line. Exit code 0 = allowed, 1 = denied, 2 = usage/input error.

  provenance | vulns | deps | drift        single checks (see each --help)
  attestations --attestation FILE --digest D   SentinelPkg / ModelGuard scan attestations
  admit --request FILE [--rollout R] [--exceptions E]   full admission decision for one pod/image
  replay --history FILE --proposed NEW_POLICY [--rollout R]   blast radius of a policy change
  promote --decisions FILE [--rollout R]      per-team audit -> warn -> enforce recommendations
  render-kyverno [--rollout R]                per-team Kyverno ClusterPolicies
  exceptions [--exceptions E]                 validate the exception register
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from datetime import datetime, timezone

from . import admission, attestations, deps, drift, kyverno, provenance, replay, vulns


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

    at = sub.add_parser("attestations", help="check SentinelPkg / ModelGuard scan attestations")
    at.add_argument("--attestation", required=True, help="cosign verify-attestation --output json (one per line)")
    at.add_argument("--digest", required=True)

    ad = sub.add_parser("admit", help="admission decision for one request")
    ad.add_argument("--request", required=True, help="JSON: namespace, image, digest, provenance[], attestations[]")
    ad.add_argument("--rollout", default="rollout.json")
    ad.add_argument("--exceptions", default="exceptions.json")

    rp = sub.add_parser("replay", help="blast radius of a policy change over recorded requests")
    rp.add_argument("--history", required=True, help="JSON lines of admission requests")
    rp.add_argument("--proposed", required=True, help="proposed policy file")
    rp.add_argument("--rollout", default="rollout.json")

    pr = sub.add_parser("promote", help="recommend per-team rollout promotions")
    pr.add_argument("--decisions", required=True, help="JSON lines of admission results with ts")
    pr.add_argument("--rollout", default="rollout.json")

    rk = sub.add_parser("render-kyverno", help="per-team Kyverno policies from the rollout file")
    rk.add_argument("--rollout", default="rollout.json")

    ex = sub.add_parser("exceptions", help="validate the exception register")
    ex.add_argument("--exceptions", default="exceptions.json")

    args = ap.parse_args(argv)
    try:
        policy = _load_json(args.policy)
        if args.cmd == "render-kyverno":
            print(kyverno.render(_load_json(args.rollout)))
            return 0
        if args.cmd == "exceptions":
            chk = admission.load_exceptions(_load_json(args.exceptions), policy)
            print(json.dumps({"active": [e["id"] for e in chk.active], "expired": [e["id"] for e in chk.expired],
                              "invalid": [{"id": e.get("id"), "why": why} for e, why in chk.invalid]}, indent=2))
            return 0 if not chk.invalid else 1
        if args.cmd == "admit":
            req = _load_json(args.request)
            exc_entries = _load_json(args.exceptions) if Path(args.exceptions).exists() else []
            res = admission.admit(req, policy, _load_json(args.rollout), admission.load_exceptions(exc_entries, policy))
            print(json.dumps(res.to_dict(), indent=2))
            return 0 if res.allowed else 1
        if args.cmd == "replay":
            history = _load_jsonl_or_json(args.history)
            print(json.dumps(replay.replay(history, policy, _load_json(args.proposed), _load_json(args.rollout)), indent=2))
            return 0
        if args.cmd == "promote":
            decs = _load_jsonl_or_json(args.decisions)
            print(json.dumps(replay.promote(decs, _load_json(args.rollout), datetime.now(timezone.utc)), indent=2))
            return 0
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
        elif args.cmd == "attestations":
            result = attestations.evaluate(_load_jsonl_or_json(args.attestation), args.digest, policy)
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
