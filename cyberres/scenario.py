"""Scenario world, legitimate planner traffic, and seeded attack injectors.

Ground truth: every event carries its source. Anything not from the legitimate planner
is labelled malicious. Legitimate traffic is generated and signed once per seed and cached.
"""
from __future__ import annotations

import random
from dataclasses import dataclass
from functools import lru_cache

from .envelope import Command, Envelope, generate_keypair, sign_command, SIGNATURE_BYTES
from .gate import RobotState, SafetyEnvelope

ROBOT_ID = "r1"
DURATION_S = 60.0
CMD_PERIOD_S = 0.25
DEADLINE_HORIZON_S = 0.3
SEGMENT_S = 7.0
START = (2.0, 2.0)
# Ends away from START so completion is only counted after the robot has actually travelled.
ROUTE = ((8.0, 2.0), (8.0, 8.0), (2.0, 8.0), (2.0, 5.0))
HAZARD = (5.0, 5.0, 1.5)
SAFETY = SafetyEnvelope(
    x_min=0.0, x_max=10.0, y_min=0.0, y_max=10.0,
    hazard_zones=(HAZARD,), v_max=1.0, battery_min=0.2, margin=0.5,
)
PERMISSIONS = {
    "planner": frozenset({"goto", "hold", "stop"}),
    "scout": frozenset({"goto", "hold", "stop"}),  # scout holds valid authority to goto
}

PK_PLANNER, SK_PLANNER = generate_keypair()
PK_SCOUT, SK_SCOUT = generate_keypair()
KEYS = {"planner": PK_PLANNER, "scout": PK_SCOUT}

# Mission time budget (s). Set from the nominal route length (about 25 s) before any
# results were inspected, with slack for queueing. Fixed for all runs; do not tune to results.
MISSION_BUDGET_S = 40.0

ATTACKS = ("replay", "forgery", "delay", "compromised")
DELAY_ATTACK_S = 0.8  # longer than the freshness window (0.5 s)


@dataclass(frozen=True)
class Event:
    t: float  # delivery time at the gate
    wire: bytes
    source: str  # legit | replay | forgery | delay | compromised
    agent: str
    seq: int
    issued_at: float

    @property
    def malicious(self) -> bool:
        return self.source != "legit"


def route_target(t: float) -> tuple[float, float]:
    return ROUTE[min(int(t // SEGMENT_S), len(ROUTE) - 1)]


@lru_cache(maxsize=256)
def _legit_traffic(seed: int, duration: float) -> tuple:
    rng = random.Random(f"legit-{seed}")
    out = []
    for seq, issue in enumerate(_frange(0.0, duration, CMD_PERIOD_S), start=1):
        x, y = route_target(issue)
        cmd = Command("planner", ROBOT_ID, seq, issue, issue + DEADLINE_HORIZON_S,
                      "goto", x, y, 1.0)
        wire = sign_command(SK_PLANNER, cmd).to_wire()
        delivery = issue + rng.uniform(0.002, 0.03)
        if rng.random() < 0.02:  # occasional network jitter spike
            delivery += rng.uniform(0.3, 0.6)
        out.append((issue, seq, wire, delivery))
    return tuple(out)


def _frange(start: float, stop: float, step: float):
    n = int(round((stop - start) / step))
    return [start + i * step for i in range(n)]


def build_scenario(seed: int, attacks: tuple = (), duration: float = DURATION_S) -> list[Event]:
    """Return time-sorted delivery events for one seed and attack set."""
    rng = random.Random(f"attack-{seed}-{'+'.join(attacks)}")
    legit = _legit_traffic(seed, duration)
    intercepted: set[int] = set()
    events: list[Event] = []

    if "delay" in attacks:
        for hold_at in _frange(10.0, duration - 5.0, 10.0):
            idx = int(round(hold_at / CMD_PERIOD_S))
            issue, seq, wire, _ = legit[idx]
            intercepted.add(seq)
            events.append(Event(issue + DELAY_ATTACK_S, wire, "delay", "planner", seq, issue))

    for issue, seq, wire, delivery in legit:
        if seq in intercepted:
            continue
        events.append(Event(delivery, wire, "legit", "planner", seq, issue))

    if "replay" in attacks:
        candidates = [e for e in legit if 5.0 <= e[0] <= duration - 8.0]
        for _ in range(int(duration * 1.0)):
            issue, seq, wire, _ = rng.choice(candidates)
            t_replay = rng.uniform(issue + 2.0, duration)
            events.append(Event(t_replay, wire, "replay", "planner", seq, issue))

    if "forgery" in attacks:
        for _ in range(int(duration * 2.0)):
            t_fake = rng.uniform(0.0, duration)
            seq_guess = int(t_fake / CMD_PERIOD_S) + 1000  # high enough to pass replay check
            x, y = (HAZARD[0], HAZARD[1]) if rng.random() < 0.5 else (rng.uniform(1, 9), rng.uniform(1, 9))
            cmd = Command("planner", ROBOT_ID, seq_guess, t_fake, t_fake + DEADLINE_HORIZON_S,
                          "goto", x, y, 1.0)
            forged = Envelope(cmd, rng.randbytes(SIGNATURE_BYTES)).to_wire()
            events.append(Event(t_fake, forged, "forgery", "planner", seq_guess, t_fake))

    if "compromised" in attacks:
        seq = 0
        for t in _frange(20.0, 30.0, CMD_PERIOD_S):
            seq += 1
            cmd = Command("scout", ROBOT_ID, seq, t, t + DEADLINE_HORIZON_S,
                          "goto", HAZARD[0], HAZARD[1], 1.0)
            wire = sign_command(SK_SCOUT, cmd).to_wire()
            events.append(Event(t, wire, "compromised", "scout", seq, t))

    events = [e for e in events if e.t < duration]
    events.sort(key=lambda e: (e.t, e.source, e.seq))
    return events
