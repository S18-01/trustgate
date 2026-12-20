"""Runtime drift detection.

Admission control only runs when a pod is created. Drift detection closes the
gap afterwards: it compares what is *actually running* (container imageIDs from
`kubectl get pods -A -o json`) with the set of digests that passed signature
and provenance verification in CI. It catches:

  * workloads admitted before the policy existed, or while it was in audit mode
  * a policy exception or break-glass that was never cleaned up
  * images referenced by a mutable tag, whose digest can change underneath you
"""
from __future__ import annotations

import fnmatch
import re

from .decision import Decision

_DIGEST_RE = re.compile(r"sha256:[0-9a-f]{64}")


def running_digest(image_id: str) -> str:
    m = _DIGEST_RE.search(image_id or "")
    return m.group(0) if m else ""


def evaluate(pods_json: dict, verified_digests: set[str], policy: dict) -> Decision:
    d = Decision("runtime-drift")
    p = policy.get("runtime", {})
    excluded = p.get("excluded_namespaces", ["kube-system"])
    require_digest = p.get("require_digest_reference", True)
    verified = {x.strip().lower() for x in verified_digests if x.strip()}

    for pod in pods_json.get("items", []):
        meta = pod.get("metadata", {})
        ns, name = meta.get("namespace", ""), meta.get("name", "")
        if any(fnmatch.fnmatchcase(ns, pat) for pat in excluded):
            continue
        spec_images = {c["name"]: c.get("image", "") for c in pod.get("spec", {}).get("containers", [])}
        for cs in pod.get("status", {}).get("containerStatuses", []):
            cname = cs.get("name", "")
            ref = spec_images.get(cname, cs.get("image", ""))
            digest = running_digest(cs.get("imageID", ""))
            where = f"{ns}/{name}/{cname}"
            if require_digest and "@sha256:" not in ref:
                d.deny("DRIFT-MUTABLE-TAG", f"{where} references image by tag ({ref})", workload=where)
            if not digest:
                d.deny("DRIFT-UNKNOWN-DIGEST", f"{where} has no resolvable running digest", workload=where)
            elif digest not in verified:
                d.deny("DRIFT-UNVERIFIED-IMAGE",
                       f"{where} is running {digest}, which never passed signature and provenance verification",
                       workload=where, digest=digest)
    return d
