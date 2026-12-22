"""Valid provenance does not mean safe content (Mini Shai-Hulud, May 2026)."""
import re
from pathlib import Path

from attacks.scenarios import hijacked_pipeline

WORKFLOW = Path(__file__).resolve().parent.parent / ".github/workflows/release.yml"


def test_provenance_alone_allows_a_hijacked_pipeline_and_the_scan_blocks_it():
    prov, scans = hijacked_pipeline()
    assert prov.allowed  # accurate provenance: this really is our repo, branch and builder
    assert [f.rule for f in scans.findings if f.blocking] == ["PKG-SCAN-FAILED"]


def test_known_gap_scan_is_only_as_good_as_its_verdict():
    # If the scanner misses the malware, or a compromised release workflow forges
    # a passing scan, nothing here objects. Documented in docs/THREAT_MODEL.md.
    prov, scans = hijacked_pipeline(package_verdict="pass")
    assert prov.allowed and scans.allowed


def test_workflow_dependencies_are_pinned():
    text = WORKFLOW.read_text()
    uses = re.findall(r"uses:\s*(\S+)", text)
    assert uses
    for ref in uses:
        if ref.startswith("slsa-framework/slsa-github-generator/"):
            assert re.search(r"@v\d+\.\d+\.\d+$", ref), ref  # must be a version tag
        else:
            assert re.search(r"@[0-9a-f]{40}$", ref), ref
    for ref in re.findall(r"github\.com/S18-01/(?:sentinelpkg/cmd/sentinelpkg|modelguard)@([^\s\"]+)", text):
        assert re.fullmatch(r"[0-9a-f]{40}", ref), ref
