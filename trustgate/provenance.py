"""SLSA provenance policy evaluation.

Input is an in-toto Statement (or a DSSE envelope wrapping one, as printed by
`cosign verify-attestation --output json`) whose signature cosign has already
verified. We check *what* was built, *by whom*, *from where*:

  * the attested subject digest equals the image digest being deployed
  * the builder is an allowed (trusted, isolated) builder identity
  * the source repository and ref are allowed
  * the build type is recognised

Supports SLSA provenance v0.2 and v1. Anything unexpected denies (fail closed).
"""
from __future__ import annotations

import base64
import fnmatch
import json

from .decision import Decision

SLSA_V02 = "https://slsa.dev/provenance/v0.2"
SLSA_V1 = "https://slsa.dev/provenance/v1"
INTOTO_PAYLOAD_TYPE = "application/vnd.in-toto+json"


def load_statement(raw: dict) -> dict:
    """Accept a bare in-toto statement or a DSSE envelope and return the statement."""
    if "payloadType" in raw and "payload" in raw:
        if raw["payloadType"] != INTOTO_PAYLOAD_TYPE:
            raise ValueError(f"unexpected DSSE payloadType {raw['payloadType']!r}")
        return json.loads(base64.b64decode(raw["payload"]))
    return raw


def _normalise_repo(uri: str) -> str:
    """git+https://github.com/o/r@refs/heads/main -> https://github.com/o/r"""
    uri = uri.removeprefix("git+")
    uri = uri.split("@", 1)[0]
    return uri.removesuffix(".git").rstrip("/")


def _extract(statement: dict) -> dict:
    """Pull the fields we evaluate out of either provenance version."""
    ptype = statement.get("predicateType")
    pred = statement.get("predicate") or {}
    if ptype == SLSA_V02:
        cfg = (pred.get("invocation") or {}).get("configSource") or {}
        uri = cfg.get("uri", "")
        ref = uri.split("@", 1)[1] if "@" in uri else ""
        return {
            "version": "v0.2",
            "builder_id": (pred.get("builder") or {}).get("id", ""),
            "build_type": pred.get("buildType", ""),
            "source_repo": _normalise_repo(uri) if uri else "",
            "source_ref": ref,
        }
    if ptype == SLSA_V1:
        bd = pred.get("buildDefinition") or {}
        wf = (bd.get("externalParameters") or {}).get("workflow") or {}
        return {
            "version": "v1",
            "builder_id": ((pred.get("runDetails") or {}).get("builder") or {}).get("id", ""),
            "build_type": bd.get("buildType", ""),
            "source_repo": _normalise_repo(wf.get("repository", "")),
            "source_ref": wf.get("ref", ""),
        }
    raise ValueError(f"unsupported predicateType {ptype!r}")


def evaluate(raw: dict, expected_digest: str, policy: dict) -> Decision:
    d = Decision("provenance")
    try:
        statement = load_statement(raw)
        fields = _extract(statement)
    except (ValueError, KeyError, json.JSONDecodeError) as exc:
        d.deny("PROV-MALFORMED", f"cannot parse provenance: {exc}")
        return d

    expected = expected_digest.removeprefix("sha256:").lower()
    subjects = statement.get("subject") or []
    digests = {(s.get("digest") or {}).get("sha256", "").lower() for s in subjects}
    if not expected:
        d.deny("PROV-NO-DIGEST", "no expected image digest supplied; refusing to evaluate tags")
    elif expected not in digests:
        d.deny("PROV-SUBJECT-MISMATCH",
               "attested subject does not match the artifact being deployed "
               "(artifact tampered with, or provenance belongs to a different build)",
               expected=expected, attested=sorted(digests))

    p = policy.get("provenance", {})
    if fields["builder_id"] not in p.get("allowed_builders", []):
        d.deny("PROV-UNTRUSTED-BUILDER", "artifact was not produced by an allowed builder",
               builder=fields["builder_id"])
    if fields["source_repo"] not in p.get("allowed_source_repos", []):
        d.deny("PROV-UNTRUSTED-SOURCE", "artifact was built from an unapproved repository",
               source=fields["source_repo"])
    if not any(fnmatch.fnmatchcase(fields["source_ref"], pat) for pat in p.get("allowed_refs", [])):
        d.deny("PROV-UNTRUSTED-REF", "artifact was built from an unapproved branch or tag",
               ref=fields["source_ref"])
    allowed_types = p.get("allowed_build_types")
    if allowed_types and fields["build_type"] not in allowed_types:
        d.deny("PROV-UNKNOWN-BUILD-TYPE", "unrecognised build type", build_type=fields["build_type"])
    return d
