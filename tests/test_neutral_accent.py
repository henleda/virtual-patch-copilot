"""No F5 brand red (#e4002b) or NGINX green (#009639) in the console or the HTML report.

Railhead Labs shows screenshots of both on railheadlabs.com, and its brand rule (decision D11 of its
Phase 1b design) allows no F5 colors there. The accent both used to borrow is now the neutral teal
#0F766E: 5.03:1 on the report's #f5f5f7 and 5.47:1 on white. In the console's benchmark view the
"failed" segment and chip used --f5 to mean failure, so they keep a red: the console's own error
red #a1001b, the one .act.err and .jobbox.err already use."""
import json
import re
from pathlib import Path

from vpcopilot import report

ROOT = Path(__file__).resolve().parents[1]
CONSOLE = ROOT / "src" / "vpcopilot" / "console" / "static" / "index.html"
DEMO_REPORT = ROOT / "demo" / "out" / "report.html"
# The same pattern railheadlabs.com's check-dist `brand` rule uses: hex in any case, and rgb()/rgba().
BRAND = re.compile(r"#e4002b|#009639|rgba?\(\s*228\s*,\s*0\s*,\s*43\b|rgba?\(\s*0\s*,\s*150\s*,\s*57\b", re.I)
NEUTRAL = "#0F766E"


def _seed(out: Path):
    out.mkdir(parents=True, exist_ok=True)
    (out / "summary.json").write_text(json.dumps({"candidates": 1, "verified": 1, "policies": [],
                                                  "no_bandaid": [], "code_fix_prs": []}))
    (out / "findings.json").write_text(json.dumps([
        {"id": "a-001", "title": "SQLi login", "vuln_class": "sqli", "severity": "critical",
         "file": "api/login.js", "line": 10, "description": "d", "exploit_sketch": "e",
         "code_snippet": ""}]))
    (out / "triage.json").write_text(json.dumps([
        {"finding_id": "a-001", "bandaids": [], "no_bandaid": True, "residual_risk": "",
         "code_cure_required": True}]))
    (out / "remediations.json").write_text(json.dumps([]))


def test_report_css_and_mark_use_the_neutral_accent():
    assert BRAND.findall(report._CSS + report._MARK) == []
    assert f"--f5:{NEUTRAL};" in report._CSS
    assert f"--ok:{NEUTRAL};" in report._CSS
    assert f'fill="{NEUTRAL}"' in report._MARK


def test_a_freshly_built_report_has_no_brand_color(tmp_path):
    _seed(tmp_path)
    page = report.build_report(str(tmp_path))
    assert "SQLi login" in page
    assert BRAND.findall(page) == []
    assert NEUTRAL in page


def test_the_committed_demo_report_has_no_brand_color():
    page = DEMO_REPORT.read_text()
    assert BRAND.findall(page) == []
    assert f"--f5:{NEUTRAL};" in page


def test_the_console_has_no_brand_color():
    page = CONSOLE.read_text()
    assert BRAND.findall(page) == []
    for var in ("--f5", "--ok", "--f5-green"):
        assert re.search(rf"{var}:{NEUTRAL};", page), var


def test_the_console_still_draws_failed_in_red():
    page = CONSOLE.read_text()
    assert ".bseg.b{background:#a1001b}" in page
    assert ".bchip.b{color:#a1001b;background:#f7e3e6}" in page
