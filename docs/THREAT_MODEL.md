# TrustGate threat model

## What we protect

A container image goes from source code to a running pod. The question we must
be able to answer for any running workload is: **was this exact artifact built
by our trusted pipeline, from reviewed source, from trusted dependencies, and
has it not changed since?**

## Trust boundaries

```
 Developer ──► Source repo ──► Build (GitHub Actions) ──► Registry (GHCR) ──► Admission (Kyverno) ──► Running pod
   (1)            (2)              (3)                      (4)                    (5)                    (6)
                   ▲                ▲
            Dependencies (7)   Third-party actions (8)
```

## Threats and controls

Threat letters follow the SLSA threat model (A–I).

| # | Threat | Real-world example | Control in TrustGate | Scenario |
|---|---|---|---|---|
| A | Unreviewed source change | Direct push to a release branch | Provenance `source_ref` must be `main` or a `v*` tag; branch protection on GitHub | A4 |
| B | Build from a forked or wrong repository | Malicious PR building its own artifact | Provenance `source_repo` allowlist | A3 |
| C | Compromised build platform | SolarWinds Orion (2020) | Isolated SLSA L3 generator; builder identity allowlist; keyless certs tied to workflow identity | A2 |
| D | Compromised dependency release | xz-utils backdoor (CVE-2024-3094), ctx/PyTorch-nightly | Exact pins + `--hash`; SBOM + vulnerability gate; package behaviour analysis in [SentinelPkg](https://github.com/S18-01/sentinelpkg) | A7 |
| D | Malicious dependency released through the legitimate pipeline | Mini Shai-Hulud npm worm (2026), which carried valid SLSA Build L3 provenance | Provenance allows this by design; a passing SentinelPkg scan attestation is required as well | A11 |
| D | Dependency confusion | Birsan (2021) | No `--extra-index-url`; index allowlist; internal prefix check | A5 |
| D | Typosquatting | `colourama`, `reqeusts`-style PyPI packages | Edit-distance check against popular packages | A6 |
| F | Artifact swapped after build | Registry or CDN tampering | Subject digest in signed provenance must equal deployed digest | A1 |
| G | Registry tampering / tag re-pointing | Mutable `:latest` re-pushed | `mutateDigest` + `verifyDigest`; drift check flags tag references | A10 |
| H | Deploy an image that skipped the pipeline | Stolen registry push token | Kyverno: signature from release workflow identity required; registry allowlist | C1, C2 |
| H | Attacker signs with their own identity | Any Sigstore user can sign | `subjectRegExp` + `issuer` pin the signer to our workflow | C3 |
| – | Known-vulnerable image shipped via exception | Rubber-stamped risk acceptance | VEX must carry a justification; gate decision itself is attested | A8 |
| – | Unverified image already running | Policy in audit mode, stale break-glass | Scheduled runtime drift check | A9 |
| – | Sigstore outage used to bypass checks | Fail-open admission webhooks | `failurePolicy: Fail`; break-glass is explicit and audited | C4 |
| – | Compromised third-party GitHub Action | tj-actions/changed-files (2025) | Actions and our scanners pinned to commit SHAs (slsa-github-generator needs a version tag); minimal `permissions` per job | (process) |

## Out of scope / residual risk

- **A malicious maintainer with commit and review rights.** Provenance proves *where* code came from, not that it is benign. Two-person review and behaviour analysis (SentinelPkg) reduce, but do not remove, this risk.
- **Compromise of Sigstore itself (Fulcio CA / Rekor).** Mitigated by Rekor's public transparency, which makes mis-issuance detectable. Not prevented.
- **Vulnerabilities with no CVE yet.** The vulnerability gate only knows what scanners know.
- **Signing key / OIDC identity theft inside the release workflow.** Limited by short-lived certificates and per-job permissions, but a fully compromised workflow can sign. This is why provenance comes from the separate, isolated generator. The scan attestations (A11) are signed by the release workflow itself, so an attacker who controls that workflow could also forge a passing scan. Closing this means scanning in a separate, isolated workflow whose identity is pinned on its own, as provenance already is.
- **Malware the scanner does not recognise.** A11 only holds if SentinelPkg flags the package. Its rules are static and can be evaded.
