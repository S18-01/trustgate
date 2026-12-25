"""Render per-team Kyverno policies from the rollout file.

Each team gets its own ClusterPolicy scoped to its namespaces, with
validationFailureAction ``Enforce`` (enforce) or ``Audit`` (audit and warn;
Kyverno has no warn mode, so warn is audit at the cluster plus TrustGate's
own report to the deployer). A catch-all policy covers every namespace not
claimed by a team at the default mode, so a new namespace is never unprotected.

Every policy requires: a keyless signature from the release workflow, SLSA
provenance from the isolated generator, passing SentinelPkg, ModelGuard and
vulnerability-gate attestations, and an SPDX SBOM attestation, all signed by
the release workflow.
"""
from __future__ import annotations

SYSTEM_NAMESPACES = ["kube-system", "kyverno"]


def _ns_list(items: list[str], indent: int) -> str:
    pad = " " * indent
    return "\n".join(f'{pad}- "{n}"' for n in items)


def _policy(name: str, action: str, include: list[str] | None, exclude: list[str], image: str,
            repo: str, release_identity: str) -> str:
    match_ns = f"\n              namespaces:\n{_ns_list(include, 16)}" if include else ""
    return f"""apiVersion: kyverno.io/v1
kind: ClusterPolicy
metadata:
  name: trustgate-{name}
  annotations:
    policies.kyverno.io/title: "TrustGate supply chain policy ({name})"
    trustgate.dev/generated: "true"
spec:
  validationFailureAction: {action}
  failurePolicy: Fail
  webhookTimeoutSeconds: 30
  background: false
  rules:
    - name: verified-image
      match:
        any:
          - resources:
              kinds: [Pod]{match_ns}
      exclude:
        any:
          - resources:
              namespaces:
{_ns_list(exclude, 16)}
      verifyImages:
        - imageReferences: ["{image}*"]
          mutateDigest: true
          verifyDigest: true
          required: true
          attestors:
            - entries:
                - keyless:
                    subjectRegExp: "{release_identity}"
                    issuer: "https://token.actions.githubusercontent.com"
                    rekor:
                      url: https://rekor.sigstore.dev
          attestations:
            - type: https://slsa.dev/provenance/v0.2
              attestors:
                - entries:
                    - keyless:
                        subjectRegExp: "^https://github.com/slsa-framework/slsa-github-generator/.github/workflows/generator_container_slsa3.yml@refs/tags/v[0-9.]+$"
                        issuer: "https://token.actions.githubusercontent.com"
                        rekor:
                          url: https://rekor.sigstore.dev
              conditions:
                - all:
                    - key: "{{{{ invocation.configSource.uri }}}}"
                      operator: AnyIn
                      value: ["git+{repo}@refs/heads/main", "git+{repo}@refs/tags/v*"]
            - type: https://github.com/S18-01/sentinelpkg/predicate/scan/v1
              attestors:
                - entries:
                    - keyless:
                        subjectRegExp: "{release_identity}"
                        issuer: "https://token.actions.githubusercontent.com"
              conditions:
                - all:
                    - key: "{{{{ verdict }}}}"
                      operator: Equals
                      value: pass
            - type: https://github.com/S18-01/modelguard/predicate/scan/v1
              attestors:
                - entries:
                    - keyless:
                        subjectRegExp: "{release_identity}"
                        issuer: "https://token.actions.githubusercontent.com"
              conditions:
                - all:
                    - key: "{{{{ verdict }}}}"
                      operator: Equals
                      value: pass
            - type: https://github.com/S18-01/trustgate/vuln-gate/v1
              attestors:
                - entries:
                    - keyless:
                        subjectRegExp: "{release_identity}"
                        issuer: "https://token.actions.githubusercontent.com"
              conditions:
                - all:
                    - key: "{{{{ allowed }}}}"
                      operator: Equals
                      value: true
            - type: https://spdx.dev/Document
              attestors:
                - entries:
                    - keyless:
                        subjectRegExp: "{release_identity}"
                        issuer: "https://token.actions.githubusercontent.com"
"""


def render(rollout: dict, image: str = "ghcr.io/s18-01/trustgate", repo: str = "https://github.com/S18-01/trustgate") -> str:
    identity = f"^{repo}/.github/workflows/release.yml@refs/(heads/main|tags/v.*)$"
    docs = []
    claimed: list[str] = []
    for name, team in sorted(rollout.get("teams", {}).items()):
        action = "Enforce" if team.get("mode") == "enforce" else "Audit"
        docs.append(_policy(name, action, team["namespaces"], SYSTEM_NAMESPACES, image, repo, identity))
        claimed += team["namespaces"]
    default_action = "Enforce" if rollout.get("default_mode") == "enforce" else "Audit"
    docs.append(_policy("default", default_action, None, SYSTEM_NAMESPACES + claimed, image, repo, identity))
    return "---\n".join(docs)
