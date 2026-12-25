"""Admission must require the vulnerability-gate decision and the SBOM, bound to the deployed digest."""
from trustgate import attestations
from attacks import org

D = "sha256:" + "a" * 64
OTHER = "sha256:" + "b" * 64
POLICY = {"attestations": {"required": [
    {"type": attestations.SENTINELPKG, "max_age_days": 30},
    {"type": attestations.MODELGUARD, "max_age_days": 30},
    {"type": attestations.VULN_GATE},
    {"type": attestations.SBOM_SPDX},
]}}


def stmt(ptype, digest, predicate):
    return {"_type": "https://in-toto.io/Statement/v0.1", "predicateType": ptype,
            "subject": [{"name": "ghcr.io/s18-01/trustgate", "digest": {"sha256": digest.removeprefix("sha256:")}}],
            "predicate": predicate}


def gate(digest=D, allowed=True):
    findings = [] if allowed else [{"rule": "VULN-BLOCKED-SEVERITY", "message": "CVE-X (critical)", "blocking": True, "detail": {}}]
    return stmt(attestations.VULN_GATE, digest, {"check": "vulnerabilities", "allowed": allowed, "findings": findings})


def sbom(digest=D):
    return stmt(attestations.SBOM_SPDX, digest, {"spdxVersion": "SPDX-2.3", "name": "trustgate", "packages": []})


def scans(digest=D):
    return [org.scan_att(attestations.SENTINELPKG, digest), org.scan_att(attestations.MODELGUARD, digest)]


def rules(atts):
    d = attestations.evaluate(atts, D, POLICY, org.NOW)
    return d.allowed, {f.rule for f in d.findings if f.blocking}


def test_legitimate_image_with_all_attestations_is_admitted():
    assert rules(scans() + [gate(), sbom()]) == (True, set())


def test_missing_gate_attestation_is_denied():
    assert rules(scans() + [sbom()]) == (False, {"GATE-MISSING"})


def test_missing_sbom_attestation_is_denied():
    assert rules(scans() + [gate()]) == (False, {"SBOM-MISSING"})


def test_signed_gate_that_says_denied_is_denied():
    ok, r = rules(scans() + [gate(allowed=False), sbom()])
    assert not ok and r == {"GATE-DENIED"}


def test_attestations_for_another_digest_are_denied():
    ok, r = rules(scans() + [gate(OTHER), sbom(OTHER)])
    assert not ok and r == {"GATE-SUBJECT-MISMATCH", "SBOM-SUBJECT-MISMATCH"}


def test_wrong_predicate_content_is_denied():
    bad_gate = stmt(attestations.VULN_GATE, D, {"allowed": "true"})          # string, not a decision
    bad_sbom = stmt(attestations.SBOM_SPDX, D, {"bomFormat": "CycloneDX"})   # not SPDX
    ok, r = rules(scans() + [bad_gate, bad_sbom])
    assert not ok and r == {"GATE-MALFORMED", "SBOM-MALFORMED"}


def test_a_passing_gate_alongside_an_older_failing_one_is_admitted():
    assert rules(scans() + [gate(allowed=False), gate(), sbom()]) == (True, set())


def test_existing_policy_without_new_requirements_is_unchanged():
    base = {"attestations": {"required": POLICY["attestations"]["required"][:2]}}
    assert attestations.evaluate(scans(), D, base, org.NOW).allowed
