"""A probe that says no is an answer, not a fault (show mutation status, show processes)."""

from usmd_rdsh.cli.actions.catalog import run_result


def test_a_negative_probe_reads_as_not_taking_clients():
    assert run_result("probe", False) == "no (not taking clients)"
    assert run_result("probe", True) == "ok"


def test_other_sequences_still_fail():
    assert run_result("check_health", False) == "FAILED"
    assert run_result("build", True) == "ok"
