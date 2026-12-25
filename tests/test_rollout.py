"""Org rollout, exceptions, cache, metrics, replay, promotion, Kyverno rendering and scan attestations."""
import json
from datetime import date, datetime, timezone

import yaml

from attacks import org
from attacks.scenarios import slsa_v1
from trustgate import admission, attestations, cli, kyverno, replay

POLICY = org.policy()
TODAY = date(2026, 12, 20)
D = "sha256:" + "1" * 64
ROLLOUT = {"default_mode": "audit", "promotion": {"min_evaluations": 3, "min_days_in_stage": 7, "max_violation_rate": 0.0},
           "teams": {"pay": {"namespaces": ["pay", "pay-*"], "mode": "enforce"},
                     "ml": {"namespaces": ["ml-*"], "mode": "warn", "stage_since": "2026-12-01"},
                     "data": {"namespaces": ["data-*"], "mode": "audit", "stage_since": "2026-12-18"}}}
NO_EXC = admission.validate_exceptions([], TODAY, 30)


def req(ns, r):
    return {**r, "namespace": ns, "image": "ghcr.io/s18-01/trustgate", "now": org.NOW}


# ---------- scan attestations ----------

def test_attestations_pass_and_each_failure_mode():
    ok = attestations.evaluate(org.legit(D)["attestations"], D, POLICY, org.NOW)
    assert ok.allowed
    cases = {"no-pkg-scan": "PKG-SCAN-MISSING", "pkg-scan-failed": "PKG-SCAN-FAILED",
             "model-scan-failed": "MODEL-SCAN-FAILED", "stale-scan": "PKG-SCAN-STALE",
             "foreign-scanner": "PKG-SCAN-UNKNOWN-SCANNER"}
    for kind, rule in cases.items():
        d = attestations.evaluate(org.attack(kind, D)["attestations"], D, POLICY, org.NOW)
        assert rule in [f.rule for f in d.findings], (kind, d.to_dict())
    other = attestations.evaluate(org.legit("sha256:" + "2" * 64)["attestations"], D, POLICY, org.NOW)
    assert "PKG-SCAN-SUBJECT-MISMATCH" in [f.rule for f in other.findings]


def test_one_good_attestation_among_bad_ones_is_enough():
    atts = [org.scan_att(attestations.SENTINELPKG, D, "fail"), org.scan_att(attestations.SENTINELPKG, D),
            org.scan_att(attestations.MODELGUARD, D)]
    assert attestations.evaluate(atts, D, POLICY, org.NOW).allowed  # a rescan after a fix supersedes the old result


# ---------- rollout modes ----------

def test_modes_per_team():
    bad = org.attack("pkg-scan-failed", D)
    r_pay = admission.admit(req("pay-api", bad), POLICY, ROLLOUT, NO_EXC)
    r_ml = admission.admit(req("ml-train", bad), POLICY, ROLLOUT, NO_EXC)
    r_data = admission.admit(req("data-etl", bad), POLICY, ROLLOUT, NO_EXC)
    r_new = admission.admit(req("brand-new-ns", bad), POLICY, ROLLOUT, NO_EXC)
    assert (r_pay.allowed, r_pay.outcome) == (False, "denied")
    assert (r_ml.allowed, r_ml.outcome) == (True, "warned")
    assert (r_data.allowed, r_data.outcome) == (True, "would-block")
    assert r_new.team == "default" and r_new.outcome == "would-block"
    assert admission.admit(req("pay-api", org.legit(D)), POLICY, ROLLOUT, NO_EXC).outcome == "allowed"


def test_unknown_mode_fails_closed():
    ro = {"default_mode": "yolo", "teams": {}}
    assert admission.team_for("x", ro) == ("default", "enforce")


# ---------- exceptions ----------

EXC = {"id": "EXC-1", "owner": "ml-infra", "reason": "vendor pickle, fix in v3.2", "ticket": "SEC-1",
       "rule": "MODEL-SCAN-FAILED", "scope": {"namespace": "pay-*"}, "created": "2026-12-15", "expires": "2027-01-10"}


def test_exception_covers_only_its_rule_and_scope():
    exc = admission.validate_exceptions([EXC], TODAY, 30)
    assert [e["id"] for e in exc.active] == ["EXC-1"]
    r = admission.admit(req("pay-api", org.attack("model-scan-failed", D)), POLICY, ROLLOUT, exc)
    assert r.allowed and r.excepted[0]["exception"] == "EXC-1"
    r2 = admission.admit(req("pay-api", org.attack("pkg-scan-failed", D)), POLICY, ROLLOUT, exc)
    assert not r2.allowed  # different rule
    r3 = admission.admit(req("payx", org.attack("model-scan-failed", D)), POLICY, {**ROLLOUT, "default_mode": "enforce"}, exc)
    assert not r3.allowed  # outside scope


def test_exception_register_rejects_bad_entries():
    entries = [
        {**EXC, "id": "OLD", "created": "2026-11-01", "expires": "2026-12-01"},                   # expired
        {**EXC, "id": "LONG", "created": "2026-12-15", "expires": "2027-06-01"},                  # too long
        {**EXC, "id": "WILD", "rule": "*"},                                                        # blanket
        {k: v for k, v in EXC.items() if k != "owner"} | {"id": "NOOWNER"},                       # unowned
        {**EXC, "id": "BADDATE", "expires": "next week"},
    ]
    chk = admission.validate_exceptions(entries, TODAY, 30)
    assert [e["id"] for e in chk.expired] == ["OLD"]
    assert {e["id"] for e, _ in chk.invalid} == {"LONG", "WILD", "NOOWNER", "BADDATE"}
    assert not chk.active


def test_unscoped_exception_never_applies():
    exc = admission.validate_exceptions([{**EXC, "scope": {}}], TODAY, 30)
    assert not admission.admit(req("pay-api", org.attack("model-scan-failed", D)), POLICY, ROLLOUT, exc).allowed


# ---------- cache and metrics ----------

def test_cache_hits_and_policy_change_invalidates():
    t = [0.0]
    cache = admission.VerificationCache(ttl_seconds=10, clock=lambda: t[0])
    r = req("pay-api", org.legit(D))
    assert not admission.admit(r, POLICY, ROLLOUT, NO_EXC, cache).cache_hit
    assert admission.admit(r, POLICY, ROLLOUT, NO_EXC, cache).cache_hit
    stricter = json.loads(json.dumps(POLICY))
    stricter["provenance"]["allowed_refs"] = ["refs/tags/v*"]  # main no longer allowed
    res = admission.admit(r, stricter, ROLLOUT, NO_EXC, cache)
    assert not res.cache_hit and not res.allowed            # new policy hash: re-verified, now denied
    t[0] = 11
    assert not admission.admit(r, POLICY, ROLLOUT, NO_EXC, cache).cache_hit  # TTL expiry


def test_cache_does_not_hide_exception_or_mode_changes():
    cache = admission.VerificationCache()
    bad = req("pay-api", org.attack("model-scan-failed", D))
    assert not admission.admit(bad, POLICY, ROLLOUT, NO_EXC, cache).allowed
    exc = admission.validate_exceptions([EXC], TODAY, 30)
    assert admission.admit(bad, POLICY, ROLLOUT, exc, cache).allowed  # exception applies to a cached result


def test_tag_references_are_never_cached_and_always_violate():
    cache = admission.VerificationCache()
    r = admission.admit(req("pay-api", org.attack("tag-reference", D)), POLICY, ROLLOUT, NO_EXC, cache)
    assert not r.allowed and r.violations[0]["rule"] == "ADM-TAG-REFERENCE" and cache.misses == 0


def test_metrics_prometheus_output():
    m = admission.Metrics()
    admission.admit(req("pay-api", org.attack("forked-source", D)), POLICY, ROLLOUT, NO_EXC, metrics=m)
    admission.admit(req("pay-api", org.legit(D)), POLICY, ROLLOUT, NO_EXC, metrics=m)
    text = m.prometheus()
    assert 'trustgate_admission_decisions_total{team="pay",mode="enforce",outcome="denied"} 1' in text
    assert 'trustgate_policy_violations_total{team="pay",rule="PROV-UNTRUSTED-SOURCE"} 1' in text
    assert 'trustgate_admission_latency_ms_count 2' in text


# ---------- replay and promotion ----------

def test_replay_reports_blast_radius_per_team():
    history = [req("pay-api", org.legit("sha256:" + f"{i:064x}")) for i in range(5)]
    history += [req("ml-x", org.attack("forked-source", "sha256:" + "f" * 64))]
    proposed = json.loads(json.dumps(POLICY))
    proposed["provenance"]["allowed_refs"] = ["refs/tags/v*"]  # stop accepting builds from main
    rep = replay.replay(history, POLICY, proposed, ROLLOUT)
    assert rep["newly_blocked"] == 5 and rep["teams"]["pay"]["new_rules"] == {"PROV-UNTRUSTED-REF": 5}
    assert rep["teams"]["ml"]["newly_blocked"] == 0 and rep["teams"]["ml"]["blocked_before"] == 1


def test_promote_requires_volume_time_and_clean_rate():
    now = datetime(2026, 12, 20, tzinfo=timezone.utc)
    decs = [{"team": "ml", "mode": "warn", "outcome": "allowed"}] * 5
    decs += [{"team": "data", "mode": "audit", "outcome": "allowed"}] * 5
    rep = replay.promote(decs, ROLLOUT, now)
    assert rep["ml"]["recommend"] == "enforce"
    assert rep["data"]["recommend"] is None and "days in audit" in rep["data"]["blocked_by"][0]
    assert rep["pay"]["recommend"] is None and "already enforcing" in rep["pay"]["blocked_by"]
    dirty = decs + [{"team": "ml", "mode": "warn", "outcome": "warned"}]
    assert replay.promote(dirty, ROLLOUT, now)["ml"]["recommend"] is None


# ---------- kyverno rendering ----------

def test_render_kyverno_per_team_and_catch_all():
    docs = list(yaml.safe_load_all(kyverno.render(ROLLOUT)))
    by = {d["metadata"]["name"]: d for d in docs}
    assert by["trustgate-pay"]["spec"]["validationFailureAction"] == "Enforce"
    assert by["trustgate-ml"]["spec"]["validationFailureAction"] == "Audit"
    excl = by["trustgate-default"]["spec"]["rules"][0]["exclude"]["any"][0]["resources"]["namespaces"]
    assert {"pay", "pay-*", "ml-*", "data-*", "kube-system"} <= set(excl)
    types = [a["type"] for a in by["trustgate-pay"]["spec"]["rules"][0]["verifyImages"][0]["attestations"]]
    assert attestations.SENTINELPKG in types and attestations.MODELGUARD in types
    assert "https://github.com/S18-01/trustgate/vuln-gate/v1" in types
    assert "https://spdx.dev/Document" in types
    gate = next(x for x in by["trustgate-pay"]["spec"]["rules"][0]["verifyImages"][0]["attestations"]
                if x["type"].endswith("/vuln-gate/v1"))
    assert gate["conditions"][0]["all"][0] == {"key": "{{ allowed }}", "operator": "Equals", "value": True}


def test_static_policy_requires_gate_and_sbom_attestations():
    docs = list(yaml.safe_load_all(open("deploy/kyverno/verify-images.yaml")))
    types = [a["type"] for a in docs[0]["spec"]["rules"][0]["verifyImages"][0]["attestations"]]
    assert "https://github.com/S18-01/trustgate/vuln-gate/v1" in types
    assert "https://spdx.dev/Document" in types


# ---------- org simulation ----------

def test_org_simulation_has_no_misclassifications():
    r = org.run(3000, teams=12, images=200, attack_rate=0.2, seed=3)
    assert r["misclassified"] == 0 and r["cache_hit_rate"] > 0.8


def test_cli_admit_and_exceptions(tmp_path, capsys):
    (tmp_path / "policy.json").write_text(json.dumps(POLICY))
    (tmp_path / "rollout.json").write_text(json.dumps(ROLLOUT))
    r = org.legit(D) | {"namespace": "pay-api", "image": "ghcr.io/s18-01/trustgate"}
    (tmp_path / "req.json").write_text(json.dumps(r))
    pol, ro = str(tmp_path / "policy.json"), str(tmp_path / "rollout.json")
    # real clock: the attestation in the fixture is dated 2026-12-19, so give it a generous window
    lenient = json.loads(json.dumps(POLICY))
    for x in lenient["attestations"]["required"]:
        x["max_age_days"] = 100000
    (tmp_path / "policy.json").write_text(json.dumps(lenient))
    assert cli.main(["--policy", pol, "admit", "--request", str(tmp_path / "req.json"), "--rollout", ro,
                     "--exceptions", str(tmp_path / "none.json")]) == 0
    assert json.loads(capsys.readouterr().out)["outcome"] == "allowed"
