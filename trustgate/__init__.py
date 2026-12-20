"""TrustGate: policy checks for software supply chain integrity.

TrustGate does not verify cryptographic signatures itself. Signature and
transparency-log verification is delegated to Sigstore cosign, which is the
well-reviewed tool for that job. TrustGate evaluates the *contents* of artifacts
that cosign has already verified (SLSA provenance, vulnerability reports, VEX,
dependency manifests, cluster state) against an explicit policy, and fails
closed when anything is missing or malformed.
"""

__version__ = "0.1.0"
