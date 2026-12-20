"""Know the blast radius before you enforce, and promote teams on evidence.

replay:  re-evaluate recorded admission requests under the current and a
         proposed policy. Reports, per team and per rule, which deployments the
         change would newly block and which it would stop blocking, so a policy
         change is reviewed like a code change instead of discovered in an outage.

promote: read the admission decision log and recommend, per team, whether to
         move from audit -> warn -> enforce. A team is ready when it has enough
         decisions in its current stage, has been there long enough, and its
         unexcepted violation rate is at or below the threshold.
"""
from __future__ import annotations

from collections import Counter, defaultdict
from datetime import datetime

from .admission import MODES, team_for, verify


def replay(history: list[dict], current: dict, proposed: dict, rollout: dict) -> dict:
    teams: dict[str, dict] = defaultdict(lambda: {"requests": 0, "newly_blocked": 0, "no_longer_blocked": 0,
                                                   "blocked_before": 0, "blocked_after": 0, "new_rules": Counter()})
    examples: list[dict] = []
    for req in history:
        team, _ = team_for(req.get("namespace", ""), rollout)
        before = {f["rule"] for f in verify(req, current)}
        after = {f["rule"] for f in verify(req, proposed)}
        t = teams[team]
        t["requests"] += 1
        t["blocked_before"] += bool(before)
        t["blocked_after"] += bool(after)
        if after and not before:
            t["newly_blocked"] += 1
            if len(examples) < 20:
                examples.append({"team": team, "namespace": req.get("namespace"), "image": req.get("image"),
                                 "rules": sorted(after)})
        if before and not after:
            t["no_longer_blocked"] += 1
        for r in after - before:
            t["new_rules"][r] += 1
    out = {name: {**v, "new_rules": dict(v["new_rules"].most_common())} for name, v in sorted(teams.items())}
    total = sum(v["requests"] for v in out.values())
    newly = sum(v["newly_blocked"] for v in out.values())
    return {"requests": total, "newly_blocked": newly,
            "newly_blocked_rate": round(newly / total, 4) if total else 0.0,
            "teams": out, "examples": examples}


def promote(decisions: list[dict], rollout: dict, now: datetime) -> dict:
    """decisions: admission results with 'team', 'mode', 'outcome', 'ts' (ISO 8601)."""
    crit = rollout.get("promotion", {})
    min_n = crit.get("min_evaluations", 200)
    min_days = crit.get("min_days_in_stage", 7)
    max_rate = crit.get("max_violation_rate", 0.01)
    by_team: dict[str, list[dict]] = defaultdict(list)
    for d in decisions:
        by_team[d["team"]].append(d)
    report = {}
    for name, team in sorted(rollout.get("teams", {}).items()):
        mode = team.get("mode", rollout.get("default_mode", "audit"))
        rows = [d for d in by_team.get(name, []) if d.get("mode") == mode]
        n = len(rows)
        bad = sum(1 for d in rows if d["outcome"] in ("would-block", "warned", "denied"))
        rate = bad / n if n else 1.0
        since = team.get("stage_since")
        days = (now.date() - datetime.fromisoformat(since).date()).days if since else 0
        nxt = MODES[MODES.index(mode) + 1] if mode in MODES and mode != "enforce" else None
        reasons = []
        if nxt is None:
            reasons.append("already enforcing")
        if n < min_n:
            reasons.append(f"only {n} decisions in {mode} (need {min_n})")
        if days < min_days:
            reasons.append(f"{days} days in {mode} (need {min_days})")
        if rate > max_rate:
            reasons.append(f"violation rate {rate:.2%} > {max_rate:.2%}: fix or except the violations first")
        report[name] = {"mode": mode, "decisions": n, "violation_rate": round(rate, 4), "days_in_stage": days,
                        "recommend": nxt if not reasons else None, "blocked_by": reasons}
    return report
