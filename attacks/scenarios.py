"""Red-team scenarios against TrustGate's policy layer.

Each scenario builds the artifacts an attacker would produce, runs the relevant
TrustGate check, and records which rule (if any) stopped it. A baseline
"legitimate release" scenario must pass, so we measure false positives as well
as detections.

These run offline. The cryptographic layer (cosign signature, Rekor inclusion,
Kyverno admission) is exercised against a real cluster by
attacks/run_cluster_attacks.sh.
"""
from __future__ import annotations

import base64
import json
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

from trustgate import attestations, deps, drift, provenance, vulns
from trustgate.decision import Decision

ROOT = Path(__file__).resolve().parent.parent
POLICY = json.loads((ROOT / "policy.json").read_text())

GOOD_DIGEST = "sha256:" + "a" * 64
EVIL_DIGEST = "sha256:" + "e" * 64
BUILDER = POLICY["provenance"]["allowed_builders"][0]
REPO = POLICY["provenance"]["allowed_source_repos"][0]


def slsa_v1(digest: str, builder: str = BUILDER, repo: str = REPO, ref: str = "refs/heads/main") -> dict:
    statement = {
        "_type": "https://in-toto.io/Statement/v1",
        "subject": [{"name": "ghcr.io/s18-01/trustgate", "digest": {"sha256": digest.removeprefix("sha256:")}}],
        "predicateType": provenance.SLSA_V1,
        "predicate": {
            "buildDefinition": {
                "buildType": "https://slsa-framework.github.io/github-actions-buildtypes/workflow/v1",
                "externalParameters": {"workflow": {"repository": repo, "ref": ref,
                                                    "path": ".github/workflows/release.yml"}},
            },
            "runDetails": {"builder": {"id": builder}},
        },
    }
    # Wrap in a DSSE envelope exactly as cosign prints it.
    return {"payloadType": provenance.INTOTO_PAYLOAD_TYPE,
            "payload": base64.b64encode(json.dumps(statement).encode()).decode(),
            "signatures": [{"sig": "verified-by-cosign"}]}


def grype(*matches: tuple[str, str, str]) -> dict:
    return {"matches": [{
        "vulnerability": {"id": vid, "severity": sev, "fix": {"state": "fixed", "versions": ["9.9"]}},
        "artifact": {"name": name, "version": "1.0", "purl": f"pkg:pypi/{name}@1.0"},
    } for vid, sev, name in matches]}


HASH = "--hash=sha256:" + "0" * 64
CLEAN_REQS = f"--index-url https://pypi.internal.example/simple\nrequests==2.32.3 {HASH}\nacme-billing==1.4.0 {HASH}\n"


def pods(image_ref: str, image_id: str) -> dict:
    return {"items": [{
        "metadata": {"namespace": "prod", "name": "api-7d9f"},
        "spec": {"containers": [{"name": "api", "image": image_ref}]},
        "status": {"containerStatuses": [{"name": "api", "image": image_ref, "imageID": image_id}]},
    }]}


SCAN_TIME = datetime(2026, 12, 20, 12, 0, tzinfo=timezone.utc)


def scan(ptype: str, digest: str, verdict: str) -> dict:
    """A signed scan attestation from SentinelPkg or ModelGuard, as cosign prints it."""
    statement = {
        "_type": "https://in-toto.io/Statement/v1",
        "subject": [{"name": "ghcr.io/s18-01/trustgate", "digest": {"sha256": digest.removeprefix("sha256:")}}],
        "predicateType": ptype,
        "predicate": {"scanner": {"name": attestations.KNOWN[ptype][1]}, "verdict": verdict,
                      "scannedAt": SCAN_TIME.strftime("%Y-%m-%dT%H:%M:%SZ")},
    }
    return {"payloadType": provenance.INTOTO_PAYLOAD_TYPE,
            "payload": base64.b64encode(json.dumps(statement).encode()).decode(),
            "signatures": [{"sig": "verified-by-cosign"}]}


def hijacked_pipeline(package_verdict: str = "fail") -> tuple[Decision, Decision]:
    """Malicious code released by the real pipeline: right repo, branch and builder.

    Returns (provenance decision, scan-attestation decision). Provenance is
    accurate, so it allows; only the evidence about *content* can object.
    """
    prov = provenance.evaluate(slsa_v1(EVIL_DIGEST), EVIL_DIGEST, POLICY)
    scans = attestations.evaluate([scan(attestations.SENTINELPKG, EVIL_DIGEST, package_verdict),
                                   scan(attestations.MODELGUARD, EVIL_DIGEST, "pass")],
                                  EVIL_DIGEST, POLICY, SCAN_TIME)
    return prov, scans


def _hijacked_release() -> Decision:
    combined = Decision("release")
    for d in hijacked_pipeline():
        combined.findings += d.findings
    return combined


@dataclass
class Scenario:
    id: str
    title: str
    real_world: str
    expect_blocked: bool
    expected_rule: str | None
    run: Callable[[], Decision]


SCENARIOS: list[Scenario] = [
    Scenario("B0", "Legitimate release from main", "baseline: must be allowed", False, None,
             lambda: provenance.evaluate(slsa_v1(GOOD_DIGEST), GOOD_DIGEST, POLICY)),
    Scenario("B1", "Clean, pinned, hashed requirements", "baseline: must be allowed", False, None,
             lambda: deps.evaluate(CLEAN_REQS, POLICY)),
    Scenario("A1", "Artifact swapped after build", "SolarWinds-style tampering between build and deploy",
             True, "PROV-SUBJECT-MISMATCH",
             lambda: provenance.evaluate(slsa_v1(GOOD_DIGEST), EVIL_DIGEST, POLICY)),
    Scenario("A2", "Built by an untrusted builder (self-hosted runner / attacker workflow)",
             "Compromised or non-isolated build infrastructure", True, "PROV-UNTRUSTED-BUILDER",
             lambda: provenance.evaluate(
                 slsa_v1(EVIL_DIGEST, builder="https://github.com/attacker/fake-builder/.github/workflows/b.yml@refs/heads/main"),
                 EVIL_DIGEST, POLICY)),
    Scenario("A3", "Built from a fork of the repository", "Malicious pull request / forked source",
             True, "PROV-UNTRUSTED-SOURCE",
             lambda: provenance.evaluate(slsa_v1(EVIL_DIGEST, repo="https://github.com/attacker/trustgate"),
                                         EVIL_DIGEST, POLICY)),
    Scenario("A4", "Built from an unreviewed feature branch", "Bypassing code review", True, "PROV-UNTRUSTED-REF",
             lambda: provenance.evaluate(slsa_v1(EVIL_DIGEST, ref="refs/heads/hotfix-no-review"),
                                         EVIL_DIGEST, POLICY)),
    Scenario("A5", "Dependency confusion via --extra-index-url", "Birsan 2021 (Apple, Microsoft, PayPal)",
             True, "DEP-CONFUSION",
             lambda: deps.evaluate(
                 f"--index-url https://pypi.internal.example/simple\n--extra-index-url https://pypi.org/simple\n"
                 f"acme-billing==1.4.0 {HASH}\n", POLICY)),
    Scenario("A6", "Typosquatted dependency", "e.g. 'reqeusts', 'colourama' style packages on PyPI",
             True, "DEP-TYPOSQUAT",
             lambda: deps.evaluate(f"--index-url https://pypi.internal.example/simple\nreqeusts==2.32.3 {HASH}\n", POLICY)),
    Scenario("A7", "Unpinned dependency picks up a compromised release",
             "xz-utils 5.6.0/5.6.1 backdoor (CVE-2024-3094), ctx / PyTorch-nightly",
             True, "DEP-UNPINNED",
             lambda: deps.evaluate("--index-url https://pypi.internal.example/simple\nurllib3>=2.0\n", POLICY)),
    Scenario("A8", "Critical CVE suppressed by an unjustified VEX statement", "Abusing exceptions to ship known-vulnerable code",
             True, "VULN-BLOCKED-SEVERITY",
             lambda: vulns.evaluate(grype(("CVE-2024-3094", "Critical", "xz")), POLICY, [{"statements": [
                 {"vulnerability": {"name": "CVE-2024-3094"}, "products": [{"@id": "pkg:pypi/xz@1.0"}],
                  "status": "not_affected"}]}])),
    Scenario("A9", "Unsigned image running after admission (policy exception never removed)",
             "Break-glass deploy left in place", True, "DRIFT-UNVERIFIED-IMAGE",
             lambda: drift.evaluate(pods(f"ghcr.io/s18-01/trustgate@{EVIL_DIGEST}",
                                         f"ghcr.io/s18-01/trustgate@{EVIL_DIGEST}"), {GOOD_DIGEST}, POLICY)),
    Scenario("A10", "Workload pinned to a mutable tag", "Tag re-pointed to a malicious image", True, "DRIFT-MUTABLE-TAG",
             lambda: drift.evaluate(pods("ghcr.io/s18-01/trustgate:latest",
                                         f"ghcr.io/s18-01/trustgate@{GOOD_DIGEST}"), {GOOD_DIGEST}, POLICY)),
    Scenario("A11", "Malicious package released by the legitimate pipeline (valid provenance)",
             "Mini Shai-Hulud npm worm, May 2026: malware with valid SLSA Build L3 provenance",
             True, "PKG-SCAN-FAILED", _hijacked_release),
]


def run_all() -> list[dict]:
    results = []
    for s in SCENARIOS:
        d = s.run()
        rules = [f.rule for f in d.findings if f.blocking]
        blocked = not d.allowed
        correct = (blocked == s.expect_blocked) and (s.expected_rule is None or s.expected_rule in rules)
        results.append({"id": s.id, "title": s.title, "real_world": s.real_world,
                        "expected": "block" if s.expect_blocked else "allow",
                        "actual": "block" if blocked else "allow", "rules": rules, "correct": correct})
    return results
