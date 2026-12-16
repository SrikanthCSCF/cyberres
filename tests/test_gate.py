import math
from cyberres.envelope import Command, Envelope, generate_keypair, sign_command
from cyberres.gate import AuthorizationGate, GateConfig, Reason, RobotState, SafetyEnvelope
from cyberres.scenario import HAZARD, PERMISSIONS, ROBOT_ID, SAFETY

PK, SK = generate_keypair()
PK2, SK2 = generate_keypair()
ROBOT = RobotState(2.0, 2.0, 1.0)


def make_gate(**flags):
    cfg = GateConfig(robot_id=ROBOT_ID, keys={"planner": PK, "scout": PK2}, permissions=PERMISSIONS,
                     safety=SAFETY, **flags)
    return AuthorizationGate(cfg)


def cmd(seq=1, issued=10.0, deadline=10.3, x=8.0, y=2.0, speed=1.0, kind="goto", agent="planner", robot=ROBOT_ID):
    return Command(agent, robot, seq, issued, deadline, kind, x, y, speed)


def test_valid_command_accepted():
    g = make_gate()
    d = g.decide(sign_command(SK, cmd()).to_wire(), now=10.05, robot=ROBOT)
    assert d.accepted and d.reason == Reason.OK


def test_forged_signature_rejected():
    g = make_gate()
    d = g.decide(sign_command(SK2, cmd()).to_wire(), now=10.05, robot=ROBOT)  # planner id, wrong key
    assert not d.accepted and d.reason == Reason.BAD_SIGNATURE


def test_unknown_agent_rejected():
    g = make_gate()
    d = g.decide(sign_command(SK, cmd(agent="ghost")).to_wire(), now=10.05, robot=ROBOT)
    assert d.reason == Reason.UNKNOWN_AGENT


def test_wrong_robot_rejected():
    g = make_gate()
    d = g.decide(sign_command(SK, cmd(robot="r9")).to_wire(), now=10.05, robot=ROBOT)
    assert d.reason == Reason.WRONG_ROBOT


def test_hold_is_not_permitted_for_unknown_kind_but_permitted_kinds_pass():
    g = make_gate()
    d = g.decide(sign_command(SK, cmd(kind="hold", x=0, y=0)).to_wire(), now=10.05, robot=ROBOT)
    assert d.accepted


def test_replay_rejected_after_first_accept():
    g = make_gate()
    wire = sign_command(SK, cmd(seq=5)).to_wire()
    assert g.decide(wire, now=10.05, robot=ROBOT).accepted
    d = g.decide(wire, now=10.06, robot=ROBOT)
    assert d.reason == Reason.REPLAY


def test_stale_command_rejected():
    g = make_gate()
    d = g.decide(sign_command(SK, cmd(issued=10.0, deadline=12.0)).to_wire(), now=10.9, robot=ROBOT)
    assert d.reason == Reason.STALE


def test_future_timestamp_rejected():
    g = make_gate()
    d = g.decide(sign_command(SK, cmd(issued=11.0, deadline=11.3)).to_wire(), now=10.0, robot=ROBOT)
    assert d.reason == Reason.FUTURE_TIMESTAMP


def test_deadline_infeasible_rejected():
    g = make_gate()
    d = g.decide(sign_command(SK, cmd(issued=10.0, deadline=10.001)).to_wire(), now=10.0, robot=ROBOT)
    assert d.reason == Reason.DEADLINE_INFEASIBLE


def test_hazard_target_rejected_even_though_signed_and_fresh():
    g = make_gate()
    d = g.decide(sign_command(SK, cmd(x=HAZARD[0], y=HAZARD[1])).to_wire(), now=10.05, robot=ROBOT)
    assert d.reason == Reason.UNSAFE_STATE and d.detail == "HAZARD_TARGET"


def test_hazard_path_rejected():
    g = make_gate()
    # Target beyond the hazard, but the straight path from (2,5) to (8,5) crosses it.
    d = g.decide(sign_command(SK, cmd(x=8.0, y=5.0)).to_wire(), now=10.05, robot=RobotState(2.0, 5.0, 1.0))
    assert d.reason == Reason.UNSAFE_STATE and d.detail == "HAZARD_PATH"


def test_over_speed_and_geofence_rejected():
    g = make_gate()
    assert g.decide(sign_command(SK, cmd(speed=5.0)).to_wire(), now=10.05, robot=ROBOT).detail == "SPEED"
    # Sequence numbers are consumed once authenticated, so use a fresh one for the second case.
    assert g.decide(sign_command(SK, cmd(seq=2, x=20.0)).to_wire(), now=10.05, robot=ROBOT).detail == "GEOFENCE"


def test_low_battery_rejects_motion():
    g = make_gate()
    d = g.decide(sign_command(SK, cmd()).to_wire(), now=10.05, robot=RobotState(2.0, 2.0, 0.1))
    assert d.detail == "BATTERY"


def test_ablated_gate_accepts_what_full_gate_rejects():
    g = make_gate(check_freshness=False, check_deadline=False, check_state=False)
    wire = sign_command(SK, cmd(x=HAZARD[0], y=HAZARD[1], issued=0.0, deadline=0.1)).to_wire()
    assert g.decide(wire, now=50.0, robot=ROBOT).accepted


def test_malformed_and_nonfinite_rejected():
    g = make_gate()
    assert g.decide(b"garbage", now=0.0, robot=ROBOT).reason == Reason.MALFORMED
    bad = sign_command(SK, cmd(x=math.nan))
    assert g.decide(bad.to_wire(), now=10.05, robot=ROBOT).reason == Reason.MALFORMED
