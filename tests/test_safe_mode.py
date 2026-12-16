import pytest
from cyberres.envelope import Command
from cyberres.gate import Decision, Reason
from cyberres.safe_mode import Mode, SafeModeConfig, SafeModeController

ACCEPT = Decision(True, Reason.OK, Command("p", "r", 1, 0, 1, "goto", 1, 1, 1))


def rej(reason=Reason.REPLAY):
    return Decision(False, reason, None)


def test_degraded_then_hold_after_threshold():
    m = SafeModeController(SafeModeConfig(reject_threshold=3, reject_window_s=2.0))
    m.observe(rej(), 0.0, False); assert m.mode == Mode.DEGRADED
    m.observe(rej(), 0.1, False); m.observe(rej(), 0.2, False)
    assert m.mode == Mode.SAFE_HOLD


def test_unsafe_state_triggers_hold_immediately():
    m = SafeModeController()
    m.observe(rej(Reason.UNSAFE_STATE), 1.0, False)
    assert m.mode == Mode.SAFE_HOLD


def test_hold_blocks_goto_but_allows_hold_and_stop():
    m = SafeModeController()
    m.observe(rej(Reason.UNSAFE_STATE), 1.0, False)
    assert not m.may_execute("goto")
    assert m.may_execute("hold") and m.may_execute("stop")


def test_unauthenticated_rejects_do_not_change_mode():
    m = SafeModeController(SafeModeConfig(reject_threshold=2))
    for i in range(50):
        m.observe(rej(Reason.BAD_SIGNATURE), 0.01 * i, False)
    assert m.mode == Mode.NOMINAL and m.unauthenticated_rejects == 50


def test_unauthenticated_rejects_counted_when_flag_set():
    m = SafeModeController(SafeModeConfig(reject_threshold=2, count_unauthenticated=True))
    m.observe(rej(Reason.BAD_SIGNATURE), 0.0, False)
    m.observe(rej(Reason.BAD_SIGNATURE), 0.1, False)
    assert m.mode == Mode.SAFE_HOLD


def test_recovery_after_quiet_period_and_accepts_records_duration():
    m = SafeModeController(SafeModeConfig(quiet_s=1.0, recovery_accepts=2))
    m.observe(rej(Reason.UNSAFE_STATE), 5.0, False)           # hold starts at t=5
    m.observe(ACCEPT, 5.5, False)
    assert m.mode == Mode.SAFE_HOLD                           # not quiet long enough
    m.observe(ACCEPT, 6.1, False)
    assert m.mode == Mode.RECOVERY
    m.observe(ACCEPT, 6.2, True)
    m.observe(ACCEPT, 6.3, True)
    assert m.mode == Mode.NOMINAL
    assert m.recovery_durations == [pytest.approx(1.3)]


def test_rejection_during_recovery_returns_to_hold():
    m = SafeModeController(SafeModeConfig(quiet_s=0.5))
    m.observe(rej(Reason.UNSAFE_STATE), 0.0, False)
    m.observe(ACCEPT, 1.0, False)
    assert m.mode == Mode.RECOVERY
    m.observe(rej(Reason.STALE), 1.1, False)
    assert m.mode == Mode.SAFE_HOLD
