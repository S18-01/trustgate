# Rolling a supply chain policy out to an organisation

Turning on "deny anything unsigned" for every team at once breaks every team
that is not ready, and the policy gets rolled back. TrustGate's admission layer
is built for the staged rollout that actually works.

## Pieces

| File / command | Purpose |
|---|---|
| `rollout.json` | Teams (namespace patterns), each in `audit`, `warn` or `enforce`, with the date it entered that stage and promotion criteria |
| `exceptions.json` | Break-glass register: id, owner, reason, ticket, one rule, a scope (namespace, image or digest) and an expiry at most `exceptions.max_days` (30) out. Expired, unowned, unscoped, blanket (`*`) or over-long entries are ignored and reported |
| `trustgate admit` | One admission decision: provenance + SentinelPkg + ModelGuard attestations, then exceptions, then the team's mode |
| `trustgate replay` | Re-runs recorded requests under a proposed policy: what would newly be blocked, per team and per rule |
| `trustgate promote` | Recommends audit -> warn -> enforce per team from the decision log (volume, days in stage, unexcepted violation rate) |
| `trustgate render-kyverno` | Per-team Kyverno ClusterPolicies (Enforce or Audit) plus a catch-all for namespaces no team has claimed |
| `trustgate exceptions` | Validates the exception register (fails CI on invalid entries) |

## How a decision is made

1. **Verify** (depends only on the image digest and the policy, so it is cached
   per digest + policy hash with a TTL): digest reference, SLSA provenance
   (subject, builder, source, ref), and the required scan attestations
   (present, matching subject, expected scanner, verdict pass, fresh).
2. **Exceptions**: each violation covered by an active exception is recorded
   with the exception id and does not count.
3. **Mode**: remaining violations deny in `enforce`, admit with a warning in
   `warn`, and admit while recording a would-block in `audit`. An unknown mode
   is treated as `enforce`.

A policy or exception change takes effect immediately: the cache key includes
the policy hash, and exceptions and modes are applied after the cache.

## Measured (in-process policy evaluation, synthetic organisation)

`python -m attacks.org --requests 20000 --teams 40 --images 800` (10% of images
are attacks or broken pipelines of 8 kinds):

| Path | p50 | p95 | p99 |
|---|---|---|---|
| cached (96% hit rate) | 0.028 ms | 0.060 ms | 0.092 ms |
| uncached (`--no-cache`) | 0.068 ms | 0.093 ms | 0.114 ms |

0 misclassifications: every attack produced a violation and no legitimate
release did. This is TrustGate's own evaluation cost. Signature checks against
Sigstore and the Kyverno webhook round trip happen in the cluster and are
measured by `attacks/run_cluster_attacks.sh`.

## Metrics

`admission.Metrics.prometheus()` exports
`trustgate_admission_decisions_total{team,mode,outcome}`,
`trustgate_policy_violations_total{team,rule}` (including audit-mode
would-blocks, which is what tells you a team is ready) and a latency histogram.
