# TrustGate

**Software supply chain integrity, enforced at build, admission and runtime, and tested against real-world attacks.**

TrustGate takes a container image from commit to cluster with evidence at every
step: SLSA Build L3 provenance, keyless Sigstore signatures recorded in the
Rekor transparency log, an SPDX SBOM, and a VEX-aware vulnerability gate whose
decision is itself attested. Kyverno admits only images that carry that
evidence from the expected identities, and a runtime drift check catches
anything that slipped past admission.

Then it attacks itself. Each control is backed by a red-team scenario modelled
on a real incident (SolarWinds, xz-utils, dependency confusion, typosquatting,
stolen registry tokens, Sigstore outage).

```
commit ─► test + red-team suite ─► build ─► SBOM (Syft) ─► scan (Grype) ─► VEX-aware gate
                                      │                                         │
                                      ▼                                         ▼
                          cosign keyless sign ◄──── attest SBOM + gate decision
                                      │
                                      ▼
                 SLSA L3 provenance (isolated slsa-github-generator)
                                      │
                                      ▼
            verify identity + Rekor + provenance policy ─► verified digests
                                      │
                                      ▼
          Kyverno admission (signature, provenance, registry) ─► running pod ─► drift check
```

[![TrustGate live demo](docs/screenshot.jpg)](https://s18-01.github.io/trustgate/)

*▶ [Open the live demo](https://s18-01.github.io/trustgate/): it runs in your browser, no install needed.*

## Results

### Policy layer (offline, runs in CI on every commit)

`python -m attacks.simulate`

| ID | Scenario | Real-world analogue | Result | Rule |
|---|---|---|---|---|
| B0 | Legitimate release from main | baseline | allowed | – |
| B1 | Clean, pinned, hashed requirements | baseline | allowed | – |
| A1 | Artifact swapped after build | SolarWinds-style tampering | blocked | PROV-SUBJECT-MISMATCH |
| A2 | Untrusted builder | Compromised build infrastructure | blocked | PROV-UNTRUSTED-BUILDER |
| A3 | Built from a fork | Malicious pull request | blocked | PROV-UNTRUSTED-SOURCE |
| A4 | Built from an unreviewed branch | Bypassing review | blocked | PROV-UNTRUSTED-REF |
| A5 | Dependency confusion | Birsan 2021 | blocked | DEP-CONFUSION |
| A6 | Typosquatted dependency | `reqeusts`-style packages | blocked | DEP-TYPOSQUAT |
| A7 | Unpinned dependency | xz-utils CVE-2024-3094 | blocked | DEP-UNPINNED |
| A8 | Critical CVE hidden by unjustified VEX | Rubber-stamped exception | blocked | VULN-BLOCKED-SEVERITY |
| A9 | Unverified image running | Stale break-glass | blocked | DRIFT-UNVERIFIED-IMAGE |
| A10 | Mutable tag | Tag re-pointed | blocked | DRIFT-MUTABLE-TAG |
| A11 | Malicious package released by the legitimate pipeline | Mini Shai-Hulud npm worm, 2026 | blocked | PKG-SCAN-FAILED |

These scenarios are regression tests for the policy logic, so they are expected
to pass. The meaningful evidence is the cluster run below.

A11 is the case provenance cannot catch: the repository, branch and builder are
all genuine, so the provenance check **allows** it, and the required SentinelPkg
scan attestation is what blocks it. It assumes the scanner recognises the
malware and that the release workflow itself is intact; see the residual risks in
[docs/THREAT_MODEL.md](docs/THREAT_MODEL.md).

### Cluster layer (live Kyverno + Sigstore)

`SIGNED_REF=ghcr.io/s18-01/trustgate@sha256:... ./attacks/run_cluster_attacks.sh`
writes `results/cluster_results.md`: signed release admitted; unsigned image,
untrusted registry, attacker-signed image and Rekor outage (fail-closed) each
denied; admission latency p50/p95.

> Results are published only from real runs. See `results/`.

## Quick start

```bash
pip install -e ".[test]"
pytest -q                       # unit tests + scenarios
python -m attacks.simulate      # red-team table

trustgate deps --requirements requirements.txt
trustgate vulns --report grype.json --vex vex/my-exception.json
trustgate provenance --attestation provenance.jsonl --digest sha256:...
trustgate drift --pods pods.json --verified verified-digests.txt
```

Exit codes: `0` allowed, `1` denied, `2` input error.

## Set up the pipeline on your fork

1. Replace `S18-01` / `s18-01` in `policy.json`, `deploy/kyverno/verify-images.yaml` and the workflow if your GitHub owner differs.
2. Pin the base image in `app/Dockerfile` by digest, and keep every `uses:` in the workflow on a commit SHA (`pinact run` updates them; slsa-github-generator must stay on a version tag).
3. Push to `main`. The `release` workflow builds, signs, attests and verifies.
4. After the first run, compare the builder ID and build type in the verified provenance with `policy.json` and adjust if the generator version differs.
5. Run the cluster attacks with the digest from the run summary.

## Repository layout

```
trustgate/        policy engine (provenance, vulns+VEX, deps, drift) - stdlib only
attacks/          red-team scenarios (offline) and live cluster attack script
deploy/kyverno/   admission policies (signature + provenance, registry allowlist)
.github/workflows release pipeline (SLSA L3, Syft, Grype, cosign keyless)
docs/             THREAT_MODEL.md, DESIGN.md
```

## Design

See [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) for threats mapped to the SLSA
threat model, and [docs/DESIGN.md](docs/DESIGN.md) for decisions and trade-offs
(keyless signing, fail-closed vs fail-open during Sigstore outages, break-glass,
why TrustGate does not re-implement cryptography).

## License

[MIT](LICENSE)
