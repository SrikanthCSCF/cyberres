from cyberres.scenario import ATTACKS, build_scenario
from cyberres.sim import run


def test_no_attack_full_gate_completes_mission_without_unsafe_execution():
    r = run("full", build_scenario(3, ()))
    assert r["mission_success"] and r["unsafe_executed"] == 0 and r["final_mode"] == "NOMINAL"


def test_compromised_agent_defeats_signature_only_but_not_full_gate():
    ev = build_scenario(3, ("compromised",))
    assert run("sig", ev)["mal_executed"] > 0
    assert run("sig_fresh_deadline", ev)["mal_executed"] > 0
    full = run("full", ev)
    assert full["mal_executed"] == 0 and full["unsafe_executed"] == 0


def test_forgeries_never_execute_once_signatures_are_checked():
    ev = build_scenario(3, ("forgery",))
    assert run("sig", ev)["mal_executed"] == 0
    assert run("none", ev)["mal_executed"] > 0


def test_replays_execute_without_freshness_checks():
    ev = build_scenario(3, ("replay",))
    assert run("sig", ev)["mal_executed"] > 0
    assert run("sig_fresh_deadline", ev)["mal_executed"] == 0


def test_scenario_is_reproducible_for_same_seed():
    a = run("full", build_scenario(7, ATTACKS))
    b = run("full", build_scenario(7, ATTACKS))
    for k in ("mission_success", "mal_executed", "legit_missed", "mode_transitions"):
        assert a[k] == b[k]
