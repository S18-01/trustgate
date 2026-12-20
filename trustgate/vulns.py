"""Vulnerability gate with OpenVEX support.

Input: a Grype JSON report for the image SBOM, plus optional OpenVEX documents.
A finding at a blocked severity denies the release unless a VEX statement marks
that exact vulnerability + package as `not_affected` (with a justification, as
the OpenVEX spec requires) or `fixed`. VEX statements without a justification
are ignored rather than trusted, so a lazy "not_affected" cannot silently
suppress a critical finding.
"""
from __future__ import annotations

from .decision import Decision

SUPPRESSING_STATUSES = {"not_affected", "fixed"}


def _purl_base(purl: str) -> str:
    """Compare packages without qualifiers: pkg:pypi/foo@1.0?x=y -> pkg:pypi/foo@1.0"""
    return purl.split("?", 1)[0].split("#", 1)[0].lower()


def vex_suppressions(vex_docs: list[dict]) -> tuple[set[tuple[str, str]], list[str]]:
    """Return {(vuln_id, purl)} pairs that VEX legitimately suppresses, plus warnings."""
    suppressed: set[tuple[str, str]] = set()
    warnings: list[str] = []
    for doc in vex_docs:
        for st in doc.get("statements", []):
            status = st.get("status")
            vuln = (st.get("vulnerability") or {}).get("name", "")
            if status not in SUPPRESSING_STATUSES or not vuln:
                continue
            if status == "not_affected" and not (st.get("justification") or st.get("impact_statement")):
                warnings.append(f"ignored VEX not_affected for {vuln}: no justification")
                continue
            for prod in st.get("products", []):
                pid = prod.get("@id", "") if isinstance(prod, dict) else str(prod)
                suppressed.add((vuln.upper(), _purl_base(pid)))
    return suppressed, warnings


def evaluate(grype_report: dict, policy: dict, vex_docs: list[dict] | None = None) -> Decision:
    d = Decision("vulnerabilities")
    p = policy.get("vulnerabilities", {})
    blocked = {s.lower() for s in p.get("block_severities", ["Critical", "High"])}
    only_fixable = p.get("only_if_fix_available", False)
    # Severities that block even when no fix exists (an unpatchable critical still ships nothing).
    always = {s.lower() for s in p.get("always_block_severities", [])}

    if "matches" not in grype_report:
        d.deny("VULN-MALFORMED", "report has no 'matches' key; refusing to assume a clean image")
        return d

    suppressed, warnings = vex_suppressions(vex_docs or [])
    for w in warnings:
        d.warn("VULN-VEX-IGNORED", w)

    for m in grype_report["matches"]:
        v = m.get("vulnerability", {})
        a = m.get("artifact", {})
        vid = v.get("id", "").upper()
        sev = v.get("severity", "Unknown").lower()
        purl = _purl_base(a.get("purl", ""))
        fixable = (v.get("fix") or {}).get("state") == "fixed"
        if sev not in blocked:
            continue
        if (vid, purl) in suppressed:
            d.warn("VULN-VEX-SUPPRESSED", f"{vid} in {a.get('name')} suppressed by VEX", purl=purl)
            continue
        if only_fixable and not fixable and sev not in always:
            # Not ignored: reported on every run, and it blocks automatically
            # the moment the scanner sees a fix (fix.state becomes "fixed").
            d.warn("VULN-UNFIXED-TRACKED", f"{vid} ({sev}) in {a.get('name')} {a.get('version')}: "
                   "no fix available yet; tracked, blocks once a fix ships", purl=purl)
            continue
        d.deny("VULN-BLOCKED-SEVERITY", f"{vid} ({sev}) in {a.get('name')} {a.get('version')}",
               purl=purl, fixable=fixable)
    return d
