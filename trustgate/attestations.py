"""Policy for third-party scan attestations attached to an image.

The release pipeline attaches signed in-toto attestations from:
  * SentinelPkg  - every package in the image was scanned for malicious behaviour
  * ModelGuard   - every model file shipped in the image was scanned without loading
  * TrustGate    - the VEX-aware vulnerability gate decision (must say allowed)
  * Syft         - an SPDX SBOM of the image

cosign verifies the signature and signer identity; this module checks what the
attestation *says*: right predicate type, subject equals the image being
deployed, verdict pass, scanned recently enough, and a recognised scanner.
A required attestation that is missing, stale or failing denies.
"""
from __future__ import annotations

from datetime import datetime, timezone

from .decision import Decision
from .provenance import load_statement

SENTINELPKG = "https://github.com/S18-01/sentinelpkg/predicate/scan/v1"
MODELGUARD = "https://github.com/S18-01/modelguard/predicate/scan/v1"
VULN_GATE = "https://github.com/S18-01/trustgate/vuln-gate/v1"
SBOM_SPDX = "https://spdx.dev/Document"
KNOWN = {SENTINELPKG: ("PKG", "sentinelpkg"), MODELGUARD: ("MODEL", "modelguard")}
# Evidence attestations: checked for subject and content, not scanner/verdict/scannedAt.
EVIDENCE = {VULN_GATE: "GATE", SBOM_SPDX: "SBOM"}


def _evidence_issues(ptype: str, tag: str, pred: dict) -> list[tuple[str, str]]:
    if ptype == VULN_GATE:
        if pred.get("check") != "vulnerabilities" or not isinstance(pred.get("allowed"), bool):
            return [(f"{tag}-MALFORMED", "vulnerability gate attestation has no boolean 'allowed' decision")]
        if pred["allowed"] is not True:
            blocking = [f.get("rule") for f in pred.get("findings", []) if f.get("blocking")]
            return [(f"{tag}-DENIED", f"vulnerability gate denied this image ({', '.join(sorted(set(blocking))) or 'no rule given'})")]
        return []
    if ptype == SBOM_SPDX and not str(pred.get("spdxVersion", "")).startswith("SPDX-"):
        return [(f"{tag}-MALFORMED", "SBOM attestation is not an SPDX document")]
    return []


def _parse_time(s: str) -> datetime | None:
    try:
        return datetime.strptime(s, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except (TypeError, ValueError):
        return None


def evaluate(envelopes: list[dict], expected_digest: str, policy: dict, now: datetime | None = None) -> Decision:
    d = Decision("attestations")
    now = now or datetime.now(timezone.utc)
    want = expected_digest.removeprefix("sha256:").lower()
    by_type: dict[str, list[dict]] = {}
    for env in envelopes:
        try:
            st = load_statement(env)
        except ValueError as exc:
            d.deny("ATT-MALFORMED", f"cannot parse attestation: {exc}")
            continue
        by_type.setdefault(st.get("predicateType", ""), []).append(st)

    for req in policy.get("attestations", {}).get("required", []):
        ptype = req["type"]
        evidence_tag = EVIDENCE.get(ptype)
        tag, scanner = KNOWN.get(ptype, (evidence_tag or "ATT", ""))
        stmts = by_type.get(ptype, [])
        if not stmts:
            rule = f"{tag}-MISSING" if evidence_tag else f"{tag}-SCAN-MISSING"
            d.deny(rule, f"required attestation {ptype} is missing")
            continue
        problems: list[tuple[str, str]] = []
        passed = False
        for st in stmts:
            digests = {(s.get("digest") or {}).get("sha256", "").lower() for s in st.get("subject") or []}
            pred = st.get("predicate") or {}
            issues = []
            if evidence_tag:
                if want not in digests:
                    issues.append((f"{tag}-SUBJECT-MISMATCH", "attestation is for a different artifact"))
                issues += _evidence_issues(ptype, tag, pred)
                if not issues:
                    passed = True
                    break
                problems.extend(issues)
                continue
            if want not in digests:
                issues.append((f"{tag}-SCAN-SUBJECT-MISMATCH", "attestation is for a different artifact"))
            if scanner and (pred.get("scanner") or {}).get("name") != scanner:
                issues.append((f"{tag}-SCAN-UNKNOWN-SCANNER", "attestation was not produced by the expected scanner"))
            if pred.get("verdict") != "pass":
                summary = pred.get("summary", {})
                issues.append((f"{tag}-SCAN-FAILED", f"scan verdict is {pred.get('verdict')!r} ({summary})"))
            ts = _parse_time(pred.get("scannedAt", ""))
            max_age = req.get("max_age_days")
            if ts is None:
                issues.append((f"{tag}-SCAN-NO-TIMESTAMP", "attestation has no valid scannedAt"))
            elif max_age is not None and (now - ts).days > max_age:
                issues.append((f"{tag}-SCAN-STALE", f"scan is {(now - ts).days} days old (max {max_age})"))
            if not issues:
                passed = True
                break
            problems.extend(issues)
        if not passed:
            seen = set()
            for rule, msg in problems:
                if rule not in seen:
                    seen.add(rule)
                    d.deny(rule, msg)
    return d
