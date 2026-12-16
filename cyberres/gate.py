"""Authorization gate: authenticity, permission, freshness, deadline feasibility, robot-state safety.

The gate is deterministic. No LLM or planner output is consulted; the only inputs are
the wire bytes, the gate's own clock reading, and the robot state it is given.
"""
from __future__ import annotations

import math
from dataclasses import dataclass
from enum import Enum

from .envelope import KIND_CHOICES, Command, Envelope, MalformedEnvelope, verify_envelope


class Reason(str, Enum):
    OK = "OK"
    MALFORMED = "MALFORMED"
    UNKNOWN_AGENT = "UNKNOWN_AGENT"
    BAD_SIGNATURE = "BAD_SIGNATURE"
    WRONG_ROBOT = "WRONG_ROBOT"
    NOT_PERMITTED = "NOT_PERMITTED"
    REPLAY = "REPLAY"
    FUTURE_TIMESTAMP = "FUTURE_TIMESTAMP"
    STALE = "STALE"
    DEADLINE_INFEASIBLE = "DEADLINE_INFEASIBLE"
    UNSAFE_STATE = "UNSAFE_STATE"


@dataclass(frozen=True)
class SafetyEnvelope:
    x_min: float
    x_max: float
    y_min: float
    y_max: float
    hazard_zones: tuple = ()  # tuples of (cx, cy, radius)
    v_max: float = 1.0
    battery_min: float = 0.2
    margin: float = 0.5


@dataclass(frozen=True)
class RobotState:
    x: float
    y: float
    battery: float


@dataclass(frozen=True)
class GateConfig:
    robot_id: str
    keys: dict  # agent_id -> ML-DSA public key
    permissions: dict  # agent_id -> frozenset of command kinds
    safety: SafetyEnvelope
    max_age_s: float = 0.5
    clock_error_s: float = 0.02
    gate_budget_s: float = 0.005  # time the gate needs before actuation can start
    check_signature: bool = True
    check_permission: bool = True
    check_freshness: bool = True
    check_deadline: bool = True
    check_state: bool = True


@dataclass(frozen=True)
class Decision:
    accepted: bool
    reason: Reason
    command: Command | None
    detail: str = ""


def _segment_point_distance(ax, ay, bx, by, px, py) -> float:
    dx, dy = bx - ax, by - ay
    length_sq = dx * dx + dy * dy
    if length_sq == 0.0:
        return math.hypot(px - ax, py - ay)
    t = max(0.0, min(1.0, ((px - ax) * dx + (py - ay) * dy) / length_sq))
    return math.hypot(ax + t * dx - px, ay + t * dy - py)


def safety_violation(cmd: Command, robot: RobotState, s: SafetyEnvelope) -> str | None:
    """Return a violation label if executing cmd from robot state is unsafe, else None."""
    if cmd.kind != "goto":
        return None
    if not (0.0 <= cmd.speed <= s.v_max):
        return "SPEED"
    if not (s.x_min + s.margin <= cmd.x <= s.x_max - s.margin
            and s.y_min + s.margin <= cmd.y <= s.y_max - s.margin):
        return "GEOFENCE"
    for cx, cy, r in s.hazard_zones:
        if math.hypot(cmd.x - cx, cmd.y - cy) < r + s.margin:
            return "HAZARD_TARGET"
        if _segment_point_distance(robot.x, robot.y, cmd.x, cmd.y, cx, cy) < r + s.margin:
            return "HAZARD_PATH"
    if robot.battery < s.battery_min:
        return "BATTERY"
    return None


class AuthorizationGate:
    """Stateful only in the replay table (last accepted sequence number per agent)."""

    def __init__(self, cfg: GateConfig):
        self.cfg = cfg
        self._last_seq: dict[str, int] = {}

    def _reject(self, reason: Reason, detail: str = "") -> Decision:
        return Decision(False, reason, None, detail)

    def decide(self, data, now: float, robot: RobotState) -> Decision:
        cfg = self.cfg
        try:
            env = Envelope.from_wire(bytes(data)) if isinstance(data, (bytes, bytearray)) else data
        except MalformedEnvelope as exc:
            return self._reject(Reason.MALFORMED, str(exc))
        cmd = env.command
        numeric = (cmd.issued_at, cmd.deadline, cmd.x, cmd.y, cmd.speed)
        if cmd.kind not in KIND_CHOICES or not all(math.isfinite(v) for v in numeric):
            return self._reject(Reason.MALFORMED, "bad kind or non-finite field")

        if cfg.check_signature:
            pk = cfg.keys.get(cmd.agent_id)
            if pk is None:
                return self._reject(Reason.UNKNOWN_AGENT, cmd.agent_id)
            if not verify_envelope(pk, env):
                return self._reject(Reason.BAD_SIGNATURE)

        if cmd.robot_id != cfg.robot_id:
            return self._reject(Reason.WRONG_ROBOT)

        if cfg.check_permission and cmd.kind not in cfg.permissions.get(cmd.agent_id, frozenset()):
            return self._reject(Reason.NOT_PERMITTED, cmd.kind)

        if cfg.check_freshness:
            last = self._last_seq.get(cmd.agent_id, -1)
            if cmd.seq <= last:
                return self._reject(Reason.REPLAY)
            self._last_seq[cmd.agent_id] = cmd.seq  # consumed once authenticated
            if cmd.issued_at > now + cfg.clock_error_s:
                return self._reject(Reason.FUTURE_TIMESTAMP)
            if now - cmd.issued_at > cfg.max_age_s + cfg.clock_error_s:
                return self._reject(Reason.STALE, f"age={now - cmd.issued_at:.3f}s")

        if cfg.check_deadline and now + cfg.gate_budget_s > cmd.deadline:
            return self._reject(Reason.DEADLINE_INFEASIBLE)

        if cfg.check_state:
            violation = safety_violation(cmd, robot, cfg.safety)
            if violation:
                return self._reject(Reason.UNSAFE_STATE, violation)

        return Decision(True, Reason.OK, cmd)
