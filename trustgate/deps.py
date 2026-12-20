"""Dependency integrity checks for Python requirements files.

Attacks covered:
  * Dependency confusion: an internal package name is resolvable from a public
    index because `--extra-index-url` (or an unapproved index) is configured.
    pip treats all indexes as equal and picks the highest version, so a public
    package with the same name and a higher version wins.
  * Typosquatting: a dependency name is within a small edit distance of a
    popular package but is not that package.
  * Unpinned / unhashed dependencies: without exact pins and --hash, a
    compromised upstream release (xz-utils style) flows straight into the build.
"""
from __future__ import annotations

import re
from importlib import resources

from .decision import Decision

_NAME_RE = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)")


def normalise(name: str) -> str:
    """PEP 503 normalisation."""
    return re.sub(r"[-_.]+", "-", name).lower()


def damerau_levenshtein(a: str, b: str) -> int:
    """Optimal string alignment distance (handles transpositions like reqeusts)."""
    d = [[0] * (len(b) + 1) for _ in range(len(a) + 1)]
    for i in range(len(a) + 1):
        d[i][0] = i
    for j in range(len(b) + 1):
        d[0][j] = j
    for i in range(1, len(a) + 1):
        for j in range(1, len(b) + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            d[i][j] = min(d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + cost)
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                d[i][j] = min(d[i][j], d[i - 2][j - 2] + 1)
    return d[len(a)][len(b)]


def popular_packages() -> set[str]:
    text = resources.files("trustgate").joinpath("data/popular_pypi.txt").read_text()
    return {normalise(l.strip()) for l in text.splitlines() if l.strip() and not l.startswith("#")}


def parse_requirements(text: str) -> tuple[list[dict], list[str]]:
    """Return (requirements, index_urls). Handles line continuations and options."""
    joined = re.sub(r"\\\n", " ", text)
    reqs, indexes = [], []
    for raw in joined.splitlines():
        line = raw.split(" #", 1)[0].strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith(("--index-url", "-i ", "--extra-index-url")):
            parts = line.replace("=", " ").split()
            if len(parts) >= 2:
                indexes.append(("extra" if parts[0] == "--extra-index-url" else "primary", parts[1]))
            continue
        m = _NAME_RE.match(line)
        if not m:
            continue
        name = m.group(1)
        reqs.append({
            "name": normalise(name.split("[", 1)[0]),
            "pinned": bool(re.search(r"==\s*[^\s;,]+", line)) and "*" not in line.split("==", 1)[1].split()[0],
            "hashed": "--hash=" in line,
            "line": raw.strip(),
        })
    return reqs, indexes


def evaluate(requirements_text: str, policy: dict) -> Decision:
    d = Decision("dependencies")
    p = policy.get("dependencies", {})
    internal_prefixes = [normalise(x) for x in p.get("internal_prefixes", [])]
    allowed_indexes = set(p.get("allowed_indexes", []))
    require_hashes = p.get("require_hashes", True)
    max_dist = p.get("typosquat_max_distance", 2)
    allowlist = {normalise(x) for x in p.get("typosquat_allowlist", [])}

    reqs, indexes = parse_requirements(requirements_text)
    popular = popular_packages()

    extra_indexes = [u for kind, u in indexes if kind == "extra"]
    unapproved = [u for _, u in indexes if allowed_indexes and u not in allowed_indexes]
    for u in unapproved:
        d.deny("DEP-UNAPPROVED-INDEX", f"package index {u} is not on the approved list", index=u)

    for r in reqs:
        name = r["name"]
        is_internal = any(name.startswith(pfx) for pfx in internal_prefixes)
        if is_internal and (extra_indexes or unapproved):
            d.deny("DEP-CONFUSION",
                   f"internal package '{name}' can be resolved from more than one index; "
                   "a public package with the same name and a higher version would win",
                   package=name, extra_indexes=extra_indexes)
        if require_hashes and not (r["pinned"] and r["hashed"]):
            d.deny("DEP-UNPINNED",
                   f"'{name}' is not pinned to an exact version with --hash; "
                   "a compromised upstream release would be pulled automatically",
                   package=name)
        if not is_internal and name not in popular and name not in allowlist:
            near = [p_ for p_ in popular if damerau_levenshtein(name, p_) <= max_dist]
            if near:
                d.deny("DEP-TYPOSQUAT",
                       f"'{name}' is one or two characters away from popular package(s) {sorted(near)}",
                       package=name, similar_to=sorted(near))
    return d
