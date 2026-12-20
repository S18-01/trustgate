"""Synthetic organisation traffic for the admission layer.

    python -m attacks.org --requests 20000 --teams 40 --images 800

Simulates many teams deploying many images. Most deployments are legitimate
releases (signed provenance plus passing SentinelPkg and ModelGuard
attestations); a configurable fraction are attacks or broken pipelines
(missing scans, failing scans, forked source, swapped artifacts, stale scans,
tag references). Each request goes through admission with the verification
cache and metrics, and the run reports latency percentiles, cache hit rate,
outcomes by mode, and a correctness check: every attack must produce a
violation and every legitimate release must produce none.

Latency here is TrustGate's in-process policy evaluation. Signature
verification against Sigstore and the Kyverno webhook round trip are separate
and are measured on a live cluster by attacks/run_cluster_attacks.sh.
"""
from __future__ import annotations

import argparse
import base64
import json
import random
from datetime import date, datetime, timedelta, timezone

from attacks.scenarios import POLICY as BASE_POLICY, slsa_v1
from trustgate import admission, attestations

NOW = datetime(2026, 12, 20, 12, 0, tzinfo=timezone.utc)


def scan_att(ptype: str, digest: str, verdict: str = "pass", age_days: int = 1, scanner: str | None = None) -> dict:
    name = scanner or ("sentinelpkg" if ptype == attestations.SENTINELPKG else "modelguard")
    st = {"_type": "https://in-toto.io/Statement/v1",
          "subject": [{"name": "ghcr.io/s18-01/trustgate", "digest": {"sha256": digest.removeprefix("sha256:")}}],
          "predicateType": ptype,
          "predicate": {"scanner": {"name": name, "version": "0.2.0"}, "verdict": verdict,
                        "scannedAt": (NOW - timedelta(days=age_days)).strftime("%Y-%m-%dT%H:%M:%SZ"),
                        "summary": {"scanned": 40, "malicious": 0 if verdict == "pass" else 1}}}
    return {"payloadType": "application/vnd.in-toto+json",
            "payload": base64.b64encode(json.dumps(st).encode()).decode(), "signatures": [{"sig": "verified-by-cosign"}]}


def policy() -> dict:
    p = json.loads(json.dumps(BASE_POLICY))
    p["attestations"] = {"required": [{"type": attestations.SENTINELPKG, "max_age_days": 30},
                                      {"type": attestations.MODELGUARD, "max_age_days": 30}]}
    p["exceptions"] = {"max_days": 30}
    return p


ATTACKS = ["no-pkg-scan", "pkg-scan-failed", "model-scan-failed", "stale-scan", "forked-source",
           "swapped-artifact", "tag-reference", "foreign-scanner"]


def legit(digest: str) -> dict:
    return {"digest": digest, "provenance": [slsa_v1(digest)],
            "attestations": [scan_att(attestations.SENTINELPKG, digest), scan_att(attestations.MODELGUARD, digest)]}


def attack(kind: str, digest: str) -> dict:
    r = legit(digest)
    S, M = attestations.SENTINELPKG, attestations.MODELGUARD
    if kind == "no-pkg-scan":
        r["attestations"] = [scan_att(M, digest)]
    elif kind == "pkg-scan-failed":
        r["attestations"] = [scan_att(S, digest, "fail"), scan_att(M, digest)]
    elif kind == "model-scan-failed":
        r["attestations"] = [scan_att(S, digest), scan_att(M, digest, "fail")]
    elif kind == "stale-scan":
        r["attestations"] = [scan_att(S, digest, age_days=90), scan_att(M, digest)]
    elif kind == "forked-source":
        r["provenance"] = [slsa_v1(digest, repo="https://github.com/attacker/trustgate")]
    elif kind == "swapped-artifact":
        r["provenance"] = [slsa_v1("sha256:" + "a" * 64)]
    elif kind == "tag-reference":
        r["digest"] = "latest"
    elif kind == "foreign-scanner":
        r["attestations"] = [scan_att(S, digest, scanner="totally-real-scanner"), scan_att(M, digest)]
    return r


def org(teams: int) -> dict:
    modes = ["enforce"] * (teams // 2) + ["warn"] * (teams // 4) + ["audit"] * (teams - teams // 2 - teams // 4)
    return {"default_mode": "audit",
            "teams": {f"team{i:02d}": {"namespaces": [f"team{i:02d}", f"team{i:02d}-*"], "mode": m}
                      for i, m in enumerate(modes)}}


def run(n: int, teams: int, images: int, attack_rate: float, seed: int, use_cache: bool = True) -> dict:
    rnd = random.Random(seed)
    pol, ro = policy(), org(teams)
    exc = admission.validate_exceptions([], date(2026, 12, 20), 30)
    cache, metrics = admission.VerificationCache(ttl_seconds=3600), admission.Metrics()
    # A fixed population of images: most are legitimate releases, some are bad.
    population = []
    for i in range(images):
        digest = "sha256:" + f"{i:064x}"
        if rnd.random() < attack_rate:
            kind = ATTACKS[i % len(ATTACKS)]
            population.append((kind, attack(kind, digest)))
        else:
            population.append(("legit", legit(digest)))
    wrong = []
    outcomes: dict[str, int] = {}
    for _ in range(n):
        kind, req = rnd.choice(population)
        t = rnd.randrange(teams)
        req = {**req, "namespace": f"team{t:02d}-svc{rnd.randrange(5)}", "image": "ghcr.io/s18-01/trustgate", "now": NOW}
        res = admission.admit(req, pol, ro, exc, cache if use_cache else None, metrics)
        outcomes[f"{res.mode}:{res.outcome}"] = outcomes.get(f"{res.mode}:{res.outcome}", 0) + 1
        if (kind == "legit") == bool(res.violations):
            wrong.append((kind, res.violations))
    return {"requests": n, "teams": teams, "unique_images": images, "attack_rate": attack_rate,
            "p50_ms": round(metrics.percentile(.50), 4), "p95_ms": round(metrics.percentile(.95), 4),
            "p99_ms": round(metrics.percentile(.99), 4),
            "cache_hit_rate": round(cache.hits / max(cache.hits + cache.misses, 1), 4),
            "outcomes": dict(sorted(outcomes.items())), "misclassified": len(wrong)}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--requests", type=int, default=20000)
    ap.add_argument("--teams", type=int, default=40)
    ap.add_argument("--images", type=int, default=800)
    ap.add_argument("--attack-rate", type=float, default=0.1)
    ap.add_argument("--seed", type=int, default=7)
    ap.add_argument("--no-cache", action="store_true", help="measure the uncached (full verification) path")
    a = ap.parse_args()
    r = run(a.requests, a.teams, a.images, a.attack_rate, a.seed, not a.no_cache)
    print(json.dumps(r, indent=2))
    return 0 if r["misclassified"] == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
