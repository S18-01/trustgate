"""Policy for third-party scan attestations attached to an image.

The release pipeline attaches signed in-toto attestations from:
  * SentinelPkg  - every package in the image was scanned for malicious behaviour
  * ModelGuard   - every model file shipped in the image was scanned without loading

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
KNOWN = {SENTINELPKG: ("PKG", "sentinelpkg"), MODELGUARD: ("MODEL", "modelguard")}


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
        tag, scanner = KNOWN.get(ptype, ("ATT", ""))
        stmts = by_type.get(ptype, [])
        if not stmts:
            d.deny(f"{tag}-SCAN-MISSING", f"required attestation {ptype} is missing")
            continue
        problems: list[tuple[str, str]] = []
        passed = False
        for st in stmts:
            digests = {(s.get("digest") or {}).get("sha256", "").lower() for s in st.get("subject") or []}
            pred = st.get("predicate") or {}
            issues = []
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
