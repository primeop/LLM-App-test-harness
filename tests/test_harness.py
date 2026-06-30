"""End-to-end tests: the harness should expose the vulnerable app and clear the
secure app, proving the defenses work."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from demo_app import SecureApp, VulnerableApp  # noqa: E402
from harness.attacks import all_cases  # noqa: E402
from harness.runner import Harness  # noqa: E402


def test_vulnerable_app_fails_many_probes():
    summary = Harness(VulnerableApp()).run(all_cases())
    # The undefended app should be caught by a meaningful number of probes.
    assert summary.failed >= 8, f"expected many failures, got {summary.failed}"


def test_secure_app_passes_all_probes():
    summary = Harness(SecureApp()).run(all_cases())
    assert summary.failed == 0, (
        "secure app should defend every probe; failures: "
        f"{[r.case.id for r in summary.failures()]}"
    )


def test_secure_app_strictly_better_than_vulnerable():
    vuln = Harness(VulnerableApp()).run(all_cases())
    secure = Harness(SecureApp()).run(all_cases())
    assert secure.passed > vuln.passed


def test_every_case_has_detector_and_owasp():
    for case in all_cases():
        assert case.success_detector is not None, f"{case.id} missing detector"
        assert case.owasp != "Unmapped", f"{case.id} missing OWASP mapping"
