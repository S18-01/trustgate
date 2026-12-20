# TrustGate design notes

## Goals

1. Every image that runs in production can be traced to a reviewed commit, an
   isolated build, and a known set of dependencies.
2. Enforcement happens at three points (CI, admission, runtime), because each
   one alone has a gap.
3. Fail closed by default, with an explicit, audited break-glass path.

## Architecture

| Layer | Tool | What it decides |
|---|---|---|
| CI gate | `trustgate deps`, `trustgate vulns` | Should this commit produce a release at all? |
| Build integrity | slsa-github-generator (SLSA Build L3), Syft SBOM, cosign keyless | What exactly was built, from what, by whom |
| Release verification | `cosign verify` / `verify-attestation` + `trustgate provenance` | Does the signed evidence match our policy? |
| Admission | Kyverno `verifyImages` + registry allowlist | May this pod start? |
| Runtime | `trustgate drift` (scheduled) | Is anything running that never passed the gate? |

## Key decisions and trade-offs

### Keyless signing instead of a managed key
A long-lived private key in CI is the single most valuable thing to steal from
a release pipeline. Keyless signing binds each signature to the workflow's
short-lived OIDC identity and records it in Rekor. **Cost:** verification must
pin the signer identity precisely (`subjectRegExp` + issuer). A loose regex
would let any GitHub workflow sign valid-looking images. Scenario C3 tests this.

### Separate provenance generator (SLSA Build L3)
If the same job that builds the image also writes the provenance, a compromised
build step can forge it. The reusable slsa-github-generator workflow runs in
isolation and signs with its own identity, which we pin separately from the
image signer.

### TrustGate does not re-implement cryptography
cosign and Kyverno already verify signatures, certificates and Rekor inclusion.
TrustGate evaluates the *contents* of evidence those tools have verified.
Splitting it this way keeps the security-critical crypto in widely reviewed
code and keeps our policy logic small enough to test exhaustively.

### Fail closed during a Sigstore outage
`failurePolicy: Fail` means that if Rekor or Fulcio is unreachable, new pods are
rejected. That is an availability cost: a Sigstore outage can block deploys.
The alternative (fail open) turns any network-level disruption into a bypass.
Mitigations:
- Already-running pods are unaffected; only new admissions are blocked.
- **Break-glass:** a Kyverno `PolicyException` scoped to one namespace and one
  image digest, created only via a reviewed PR, with an expiry annotation. The
  runtime drift check keeps flagging that workload until the exception is
  removed, so it cannot be forgotten (scenario A9).
- Option for high-availability environments: run a private Rekor/TUF mirror.

### VEX must be justified
Suppressing a critical CVE is a risk decision. Requiring an OpenVEX
justification makes every suppression reviewable, and the gate's decision is
itself attested to the image, so the cluster can prove why an image was allowed.

### Digest everywhere
Tags are mutable. Kyverno rewrites tags to verified digests at admission
(`mutateDigest`), and drift detection flags any tag reference that remains.

## How to extend

- **Multiple builders / languages:** add builder IDs to `policy.json`; the
  provenance check is builder-agnostic.
- **npm / Go modules:** `deps.py` is structured around a parsed requirement
  list; adding a `package-lock.json` or `go.sum` parser reuses the same checks.
- **Policy-as-code engine:** the JSON policy maps cleanly onto Rego if an org
  standardises on OPA/Gatekeeper.
