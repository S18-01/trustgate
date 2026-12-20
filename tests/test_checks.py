import json

import pytest

from attacks import scenarios as S
from trustgate import cli, deps, drift, provenance, vulns

POLICY = S.POLICY


# ---------- provenance ----------

def test_v1_legit_release_allowed():
    assert provenance.evaluate(S.slsa_v1(S.GOOD_DIGEST), S.GOOD_DIGEST, POLICY).allowed


def test_v02_provenance_supported():
    stmt = {
        "subject": [{"name": "x", "digest": {"sha256": "a" * 64}}],
        "predicateType": provenance.SLSA_V02,
        "predicate": {
            "builder": {"id": S.BUILDER},
            "buildType": "https://github.com/slsa-framework/slsa-github-generator/container@v1",
            "invocation": {"configSource": {"uri": f"git+{S.REPO}@refs/tags/v1.2.0"}},
        },
    }
    assert provenance.evaluate(stmt, S.GOOD_DIGEST, POLICY).allowed


@pytest.mark.parametrize("raw", [{}, {"predicateType": "https://example.com/unknown"},
                                 {"payloadType": "text/plain", "payload": "eA=="}])
def test_malformed_provenance_fails_closed(raw):
    d = provenance.evaluate(raw, S.GOOD_DIGEST, POLICY)
    assert not d.allowed and d.findings[0].rule == "PROV-MALFORMED"


def test_empty_digest_is_refused():
    d = provenance.evaluate(S.slsa_v1(S.GOOD_DIGEST), "", POLICY)
    assert "PROV-NO-DIGEST" in [f.rule for f in d.findings]


def test_ref_glob_allows_release_tags_only():
    assert provenance.evaluate(S.slsa_v1(S.GOOD_DIGEST, ref="refs/tags/v2.0.1"), S.GOOD_DIGEST, POLICY).allowed
    assert not provenance.evaluate(S.slsa_v1(S.GOOD_DIGEST, ref="refs/tags/test"), S.GOOD_DIGEST, POLICY).allowed


# ---------- vulnerabilities ----------

def test_justified_vex_suppresses_finding():
    vex = {"statements": [{"vulnerability": {"name": "CVE-2023-0001"},
                           "products": [{"@id": "pkg:pypi/foo@1.0?arch=x86"}],
                           "status": "not_affected", "justification": "vulnerable_code_not_in_execute_path"}]}
    d = vulns.evaluate(S.grype(("CVE-2023-0001", "Critical", "foo")), POLICY, [vex])
    assert d.allowed
    assert [f.rule for f in d.findings] == ["VULN-VEX-SUPPRESSED"]


def test_vex_for_other_package_does_not_suppress():
    vex = {"statements": [{"vulnerability": {"name": "CVE-2023-0001"}, "products": [{"@id": "pkg:pypi/bar@1.0"}],
                           "status": "not_affected", "justification": "component_not_present"}]}
    assert not vulns.evaluate(S.grype(("CVE-2023-0001", "High", "foo")), POLICY, [vex]).allowed


def test_low_severity_not_blocked_and_malformed_report_denied():
    assert vulns.evaluate(S.grype(("CVE-2023-0002", "Low", "foo")), POLICY).allowed
    assert vulns.evaluate({}, POLICY).findings[0].rule == "VULN-MALFORMED"


# ---------- dependencies ----------

def test_normalise_and_distance():
    assert deps.normalise("Typing_Extensions") == "typing-extensions"
    assert deps.damerau_levenshtein("reqeusts", "requests") == 1   # transposition
    assert deps.damerau_levenshtein("requests", "requests") == 0


def test_line_continuations_and_extras_parsed():
    text = f"--index-url https://pypi.internal.example/simple\nrequests[socks]==2.32.3 \\\n    {S.HASH}\n"
    reqs, idx = deps.parse_requirements(text)
    assert reqs[0]["name"] == "requests" and reqs[0]["pinned"] and reqs[0]["hashed"]
    assert idx == [("primary", "https://pypi.internal.example/simple")]


def test_unapproved_index_denied():
    d = deps.evaluate(f"--index-url https://evil.example/simple\nrequests==2.32.3 {S.HASH}\n", POLICY)
    assert "DEP-UNAPPROVED-INDEX" in [f.rule for f in d.findings]


def test_exact_popular_name_is_not_typosquat():
    d = deps.evaluate(f"--index-url https://pypi.internal.example/simple\nboto3==1.35.0 {S.HASH}\n", POLICY)
    assert d.allowed


# ---------- drift ----------

def test_verified_digest_pinned_workload_allowed():
    pods = S.pods(f"ghcr.io/s18-01/trustgate@{S.GOOD_DIGEST}",
                  f"docker-pullable://ghcr.io/s18-01/trustgate@{S.GOOD_DIGEST}")
    assert drift.evaluate(pods, {S.GOOD_DIGEST}, POLICY).allowed


def test_excluded_namespace_ignored():
    pods = S.pods("nginx:latest", "")
    pods["items"][0]["metadata"]["namespace"] = "kube-system"
    assert drift.evaluate(pods, set(), POLICY).allowed


# ---------- red-team scenarios ----------

@pytest.mark.parametrize("result", S.run_all(), ids=lambda r: r["id"])
def test_every_scenario_behaves_as_expected(result):
    assert result["correct"], result


# ---------- CLI ----------

def test_cli_exit_codes(tmp_path, capsys):
    att = tmp_path / "att.jsonl"
    att.write_text(json.dumps(S.slsa_v1(S.GOOD_DIGEST)) + "\n")
    policy = str(S.ROOT / "policy.json")
    assert cli.main(["--policy", policy, "provenance", "--attestation", str(att), "--digest", S.GOOD_DIGEST]) == 0
    assert cli.main(["--policy", policy, "provenance", "--attestation", str(att), "--digest", S.EVIL_DIGEST]) == 1
    assert cli.main(["--policy", policy, "provenance", "--attestation", str(tmp_path / "missing"),
                     "--digest", S.GOOD_DIGEST]) == 2


def test_vuln_policy_critical_always_high_only_when_fixable():
    from trustgate import vulns
    pol = {"vulnerabilities": {"block_severities": ["Critical", "High"], "always_block_severities": ["Critical"],
                               "only_if_fix_available": True}}
    def m(vid, sev, fix):
        return {"vulnerability": {"id": vid, "severity": sev, "fix": {"state": fix}},
                "artifact": {"name": "glibc", "version": "2.44", "purl": "pkg:apk/wolfi/glibc@2.44"}}
    high_unfixed = vulns.evaluate({"matches": [m("CVE-1", "High", "not-fixed")]}, pol)
    assert high_unfixed.allowed and high_unfixed.findings[0].rule == "VULN-UNFIXED-TRACKED"
    assert not vulns.evaluate({"matches": [m("CVE-2", "High", "fixed")]}, pol).allowed       # fix shipped: blocks
    assert not vulns.evaluate({"matches": [m("CVE-3", "Critical", "not-fixed")]}, pol).allowed  # critical: always
