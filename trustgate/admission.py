"""Organisation-wide admission: staged rollout, owned exceptions, caching and metrics.

Turning on "deny unsigned images" for a whole company in one step breaks every
team that is not ready. This module is how a supply chain policy is rolled out
in practice:

* Per-team rollout modes. Each team (a set of namespace patterns) is in
  ``audit`` (record what would be blocked), ``warn`` (admit, but tell the
  deployer) or ``enforce`` (deny). Teams move forward independently.
* Owned, expiring exceptions. A break-glass exception names an owner, a reason,
  a ticket, the rule and scope it covers, and an expiry no further out than the
  policy allows. Expired or malformed exceptions are ignored and reported.
* A verification cache. Signature and provenance results depend only on the
  image digest and the policy, so they are cached per (digest, policy hash)
  with a TTL; the rollout mode and exceptions are applied after the cache, so
  a policy or exception change takes effect immediately.
* Metrics. Every decision updates counters per team, mode and rule plus a
  latency histogram, exportable in Prometheus text format.
"""
from __future__ import annotations

import fnmatch
import hashlib
import json
import time
from collections import OrderedDict
from dataclasses import asdict, dataclass, field
from datetime import date, datetime, timezone

from . import attestations, provenance
from .decision import Decision

MODES = ("audit", "warn", "enforce")


# ---------------------------------------------------------------- rollout

def team_for(namespace: str, rollout: dict) -> tuple[str, str]:
    """Return (team, mode) for a namespace; unmatched namespaces use the default."""
    for name, team in sorted(rollout.get("teams", {}).items()):
        if any(fnmatch.fnmatchcase(namespace, pat) for pat in team.get("namespaces", [])):
            mode = team.get("mode", rollout.get("default_mode", "audit"))
            return name, mode if mode in MODES else "enforce"
    mode = rollout.get("default_mode", "audit")
    return "default", mode if mode in MODES else "enforce"  # unknown mode fails closed


# ---------------------------------------------------------------- exceptions

REQUIRED_EXCEPTION_FIELDS = ("id", "owner", "reason", "ticket", "rule", "scope", "expires")


@dataclass
class ExceptionCheck:
    active: list[dict] = field(default_factory=list)
    expired: list[dict] = field(default_factory=list)
    invalid: list[tuple[dict, str]] = field(default_factory=list)


def validate_exceptions(entries: list[dict], today: date, max_days: int) -> ExceptionCheck:
    out = ExceptionCheck()
    for e in entries:
        missing = [k for k in REQUIRED_EXCEPTION_FIELDS if not e.get(k)]
        if missing:
            out.invalid.append((e, f"missing {', '.join(missing)}"))
            continue
        try:
            exp = date.fromisoformat(e["expires"])
            created = date.fromisoformat(e.get("created", e["expires"]))
        except ValueError:
            out.invalid.append((e, "dates must be YYYY-MM-DD"))
            continue
        if (exp - created).days > max_days or (exp - today).days > max_days:
            out.invalid.append((e, f"expiry is more than {max_days} days out; exceptions must be short-lived"))
        elif exp < today:
            out.expired.append(e)
        elif e["rule"] == "*":
            out.invalid.append((e, "an exception must name a rule, not '*'"))
        else:
            out.active.append(e)
    return out


def _covers(exc: dict, rule: str, namespace: str, image: str, digest: str) -> bool:
    if not fnmatch.fnmatchcase(rule, exc["rule"]):
        return False
    scope = exc["scope"]
    if scope.get("namespace") and not fnmatch.fnmatchcase(namespace, scope["namespace"]):
        return False
    if scope.get("digest") and scope["digest"] != digest:
        return False
    if scope.get("image") and not fnmatch.fnmatchcase(image, scope["image"]):
        return False
    return bool(scope.get("namespace") or scope.get("digest") or scope.get("image"))  # no unscoped exceptions


# ---------------------------------------------------------------- cache

class VerificationCache:
    """LRU + TTL cache of verification findings keyed by (digest, policy hash)."""

    def __init__(self, max_entries: int = 10000, ttl_seconds: float = 300.0, clock=time.monotonic):
        self._data: OrderedDict[tuple[str, str], tuple[float, list[dict]]] = OrderedDict()
        self.max_entries, self.ttl, self.clock = max_entries, ttl_seconds, clock
        self.hits = self.misses = 0

    def get(self, key):
        item = self._data.get(key)
        if item and self.clock() - item[0] < self.ttl:
            self._data.move_to_end(key)
            self.hits += 1
            return item[1]
        if item:
            del self._data[key]
        self.misses += 1
        return None

    def put(self, key, findings: list[dict]) -> None:
        self._data[key] = (self.clock(), findings)
        self._data.move_to_end(key)
        while len(self._data) > self.max_entries:
            self._data.popitem(last=False)


def policy_hash(policy: dict) -> str:
    return hashlib.sha256(json.dumps(policy, sort_keys=True).encode()).hexdigest()[:16]


# ---------------------------------------------------------------- metrics

class Metrics:
    BUCKETS_MS = (0.1, 0.5, 1, 2, 5, 10, 25, 50, 100, 250, 1000)

    def __init__(self):
        self.decisions: dict[tuple[str, str, str], int] = {}   # (team, mode, outcome)
        self.rules: dict[tuple[str, str], int] = {}            # (team, rule)
        self.latencies: list[float] = []

    def record(self, team: str, mode: str, outcome: str, rules: list[str], latency_ms: float) -> None:
        k = (team, mode, outcome)
        self.decisions[k] = self.decisions.get(k, 0) + 1
        for r in rules:
            self.rules[(team, r)] = self.rules.get((team, r), 0) + 1
        self.latencies.append(latency_ms)

    def percentile(self, p: float) -> float:
        if not self.latencies:
            return 0.0
        s = sorted(self.latencies)
        return s[max(0, min(len(s) - 1, int(len(s) * p + 0.999999) - 1))]

    def prometheus(self) -> str:
        lines = ["# HELP trustgate_admission_decisions_total Admission decisions by team, mode and outcome",
                 "# TYPE trustgate_admission_decisions_total counter"]
        for (team, mode, outcome), n in sorted(self.decisions.items()):
            lines.append(f'trustgate_admission_decisions_total{{team="{team}",mode="{mode}",outcome="{outcome}"}} {n}')
        lines += ["# HELP trustgate_policy_violations_total Rule violations by team (including audit-mode would-blocks)",
                  "# TYPE trustgate_policy_violations_total counter"]
        for (team, rule), n in sorted(self.rules.items()):
            lines.append(f'trustgate_policy_violations_total{{team="{team}",rule="{rule}"}} {n}')
        lines += ["# HELP trustgate_admission_latency_ms Policy evaluation latency",
                  "# TYPE trustgate_admission_latency_ms histogram"]
        for b in self.BUCKETS_MS:
            lines.append(f'trustgate_admission_latency_ms_bucket{{le="{b}"}} {sum(1 for x in self.latencies if x <= b)}')
        lines.append(f'trustgate_admission_latency_ms_bucket{{le="+Inf"}} {len(self.latencies)}')
        lines.append(f"trustgate_admission_latency_ms_sum {sum(self.latencies):.3f}")
        lines.append(f"trustgate_admission_latency_ms_count {len(self.latencies)}")
        return "\n".join(lines) + "\n"


# ---------------------------------------------------------------- admission

@dataclass
class Result:
    allowed: bool
    team: str
    mode: str
    outcome: str                  # allowed | denied | would-block (audit) | warned
    violations: list[dict]        # blocking findings not covered by an exception
    excepted: list[dict]          # findings covered by an active exception (with its id)
    cache_hit: bool
    latency_ms: float

    def to_dict(self) -> dict:
        return asdict(self)


def verify(request: dict, policy: dict) -> list[dict]:
    """Image-level checks: depend only on the image digest and the policy."""
    findings: list[dict] = []
    digest = request.get("digest", "")
    if not digest.startswith("sha256:"):
        return [{"rule": "ADM-TAG-REFERENCE", "message": "image is not referenced by digest"}]
    provs = request.get("provenance") or []
    decs = [provenance.evaluate(p, digest, policy) for p in provs]
    best = next((x for x in decs if x.allowed), decs[0] if decs else None)
    if best is None:
        findings.append({"rule": "PROV-MISSING", "message": "no verified SLSA provenance"})
    else:
        findings += [{"rule": f.rule, "message": f.message} for f in best.findings if f.blocking]
    att: Decision = attestations.evaluate(request.get("attestations") or [], digest, policy, request.get("now"))
    findings += [{"rule": f.rule, "message": f.message} for f in att.findings if f.blocking]
    return findings


def admit(request: dict, policy: dict, rollout: dict, exceptions: ExceptionCheck,
          cache: VerificationCache | None = None, metrics: Metrics | None = None) -> Result:
    t0 = time.perf_counter()
    ns, image, digest = request.get("namespace", ""), request.get("image", ""), request.get("digest", "")
    team, mode = team_for(ns, rollout)
    key = (digest, policy_hash(policy))
    cached = cache.get(key) if cache and digest.startswith("sha256:") else None
    hit = cached is not None
    findings = cached if hit else verify(request, policy)
    if cache and not hit and digest.startswith("sha256:"):
        cache.put(key, findings)

    violations, excepted = [], []
    for f in findings:
        exc = next((e for e in exceptions.active if _covers(e, f["rule"], ns, image, digest)), None)
        (excepted if exc else violations).append({**f, **({"exception": exc["id"]} if exc else {})})

    if not violations:
        outcome, allowed = "allowed", True
    elif mode == "enforce":
        outcome, allowed = "denied", False
    elif mode == "warn":
        outcome, allowed = "warned", True
    else:
        outcome, allowed = "would-block", True
    latency = (time.perf_counter() - t0) * 1000
    if metrics:
        metrics.record(team, mode, outcome, [v["rule"] for v in violations], latency)
    return Result(allowed, team, mode, outcome, violations, excepted, hit, round(latency, 4))


def load_exceptions(entries: list[dict], policy: dict, today: date | None = None) -> ExceptionCheck:
    today = today or datetime.now(timezone.utc).date()
    return validate_exceptions(entries, today, policy.get("exceptions", {}).get("max_days", 30))
