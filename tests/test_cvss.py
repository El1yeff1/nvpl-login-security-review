import importlib.util
from pathlib import Path

import pytest

SPEC = importlib.util.spec_from_file_location(
    "cvss_calc", Path(__file__).resolve().parents[1] / "exploits" / "cvss_calc.py")
cvss = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(cvss)


@pytest.mark.parametrize("name, expected", [
    ("#01 SQL Injection", 9.8),
    ("#02 Unsalted MD5 storage", 5.9),
    ("#03 No rate limit (brute)", 5.9),
    ("#04 Username enumeration", 5.3),
    ("#05 Security misconfig", 9.8),
])
def test_report_findings(name, expected):
    assert cvss.score(cvss.FINDINGS[name]) == expected


def test_no_impact_scores_zero():
    assert cvss.score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N") == 0.0


@pytest.mark.parametrize("score, label", [
    (0.0, "None"), (0.1, "Low"), (3.9, "Low"), (4.0, "Medium"), (6.9, "Medium"),
    (7.0, "High"), (8.9, "High"), (9.0, "Critical"), (10.0, "Critical"),
])
def test_severity_boundaries(score, label):
    assert cvss.sev(score) == label
