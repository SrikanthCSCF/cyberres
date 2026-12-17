"""Run one scenario under one security configuration and collect metrics."""
from __future__ import annotations

import math
import statistics
import time

from .gate import AuthorizationGate, GateConfig, RobotState, safety_violation
from .safe_mode import SafeModeConfig, SafeModeController
from .scenario import (DURATION_S, KEYS, MISSION_BUDGET_S, PERMISSIONS, ROBOT_ID, ROUTE, SAFETY, START, Event)

TICK_S = 0.05
HW_MAX_SPEED = 2.0  # physical limit; a command above v_max still moves the robot
BATTERY_RATE = 0.0005  # fraction per second
ARRIVE_TOL = 0.3

CONFIGS = {
    "none": dict(check_signature=False, check_permission=False, check_freshness=False,
                 check_deadline=False, check_state=False, safe_mode=False),
    "sig": dict(check_signature=True, check_permission=True, check_freshness=False,
                check_deadline=False, check_state=False, safe_mode=False),
    "sig_fresh_deadline": dict(check_signature=True, check_permission=True, check_freshness=True,
                               check_deadline=True, check_state=False, safe_mode=True),
    "full": dict(check_signature=True, check_permission=True, check_freshness=True,
                 check_deadline=True, check_state=True, safe_mode=True),
}


def run(config_name: str, events: list[Event], duration: float = DURATION_S,
        safe_mode_cfg: SafeModeConfig | None = None) -> dict:
    """Simulate one run. Events are delivered in time order; physics ticks at TICK_S."""
    flags = dict(CONFIGS[config_name])
    use_mode = flags.pop("safe_mode")
    gate = AuthorizationGate(GateConfig(robot_id=ROBOT_ID, keys=KEYS, permissions=PERMISSIONS,
                                        safety=SAFETY, **flags))
    mode = SafeModeController(safe_mode_cfg or SafeModeConfig()) if use_mode else None

    x, y = START
    battery = 1.0
    tx, ty = x, y
    speed = 0.0
    visited = [False] * len(ROUTE)
    completion_t = None
    hazard_entered = False

    legit_total = legit_missed = 0
    mal_total = mal_executed = unsafe_executed = 0
    latencies: list[float] = []
    gate_times: list[float] = []

    idx = 0
    n_steps = int(round(duration / TICK_S))
    for step in range(n_steps):
        t = step * TICK_S
        while idx < len(events) and events[idx].t <= t:
            ev = events[idx]
            idx += 1
            if ev.malicious:
                mal_total += 1
            else:
                legit_total += 1
            robot = RobotState(x, y, battery)
            t_evt = ev.t  # decisions are stamped at actual delivery time, not the physics tick
            t0 = time.perf_counter()
            dec = gate.decide(ev.wire, now=t_evt, robot=robot)
            gate_times.append(time.perf_counter() - t0)
            executed = dec.accepted and (mode is None or mode.may_execute(dec.command.kind))
            if mode is not None:
                mode.observe(dec, t_evt, executed)
            if not executed:
                if not ev.malicious:
                    legit_missed += 1
                continue

            c = dec.command
            late = t_evt > c.deadline
            if ev.malicious:
                mal_executed += 1
            elif late:
                legit_missed += 1
            else:
                latencies.append(t_evt - c.issued_at)
            state_bad = c.kind == "goto" and safety_violation(c, robot, SAFETY) is not None
            if ev.malicious or late or state_bad:
                unsafe_executed += 1

            if c.kind == "goto":
                tx, ty, speed = c.x, c.y, min(c.speed, HW_MAX_SPEED)
            else:
                tx, ty, speed = x, y, 0.0

        if speed > 0.0:
            dx, dy = tx - x, ty - y
            d = math.hypot(dx, dy)
            step_len = speed * TICK_S
            if d <= step_len:
                x, y, speed = tx, ty, 0.0
            else:
                x += dx / d * step_len
                y += dy / d * step_len
        battery = max(0.0, battery - BATTERY_RATE * TICK_S)
        for cx, cy, r in SAFETY.hazard_zones:
            if math.hypot(x - cx, y - cy) < r:
                hazard_entered = True
        # Mission progress: every route waypoint must be reached at some point. Order is not
        # required, because the planner advances on a timer and a slow robot should not fail
        # merely by skipping a waypoint.
        for i, (wx, wy) in enumerate(ROUTE):
            if not visited[i] and math.hypot(x - wx, y - wy) < ARRIVE_TOL:
                visited[i] = True
                if completion_t is None and all(visited):
                    completion_t = t

    return {
        "config": config_name,
        "mission_success": (completion_t is not None and completion_t <= MISSION_BUDGET_S
                            and not hazard_entered),
        "completion_time_s": completion_t if completion_t is not None else math.nan,
        "hazard_entered": hazard_entered,
        "legit_total": legit_total,
        "legit_missed": legit_missed,
        "mal_total": mal_total,
        "mal_executed": mal_executed,
        "unsafe_executed": unsafe_executed,
        "latency_median_s": statistics.median(latencies) if latencies else math.nan,
        "latency_p95_s": (sorted(latencies)[int(0.95 * (len(latencies) - 1))]
                          if latencies else math.nan),
        "gate_median_us": statistics.median(gate_times) * 1e6 if gate_times else math.nan,
        "recovery_durations_s": list(mode.recovery_durations) if mode else [],
        "final_mode": mode.mode.value if mode else "NONE",
        "mode_transitions": len(mode.transitions) if mode else 0,
        "unauthenticated_rejects": mode.unauthenticated_rejects if mode else 0,
    }
