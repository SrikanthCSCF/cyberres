"""Predefined safe-behaviour state machine driven by gate decisions.

NOMINAL -> DEGRADED on any rejection; -> SAFE_HOLD on an UNSAFE_STATE rejection or when
rejections in the window reach the threshold. SAFE_HOLD -> RECOVERY after a quiet period
with no rejections. RECOVERY -> NOMINAL after enough executed commands; any rejection in
RECOVERY returns to SAFE_HOLD. In SAFE_HOLD only hold and stop may execute.
"""
from __future__ import annotations

import math
from collections import deque
from dataclasses import dataclass, field
from enum import Enum

from .gate import Reason

# Rejections anyone on the network can produce at no cost. They are logged but do not
# drive the state machine unless count_unauthenticated is set (ablation only).
UNAUTHENTICATED = frozenset({Reason.BAD_SIGNATURE, Reason.UNKNOWN_AGENT, Reason.MALFORMED})


class Mode(str, Enum):
    NOMINAL = "NOMINAL"
    DEGRADED = "DEGRADED"
    SAFE_HOLD = "SAFE_HOLD"
    RECOVERY = "RECOVERY"


@dataclass(frozen=True)
class SafeModeConfig:
    reject_window_s: float = 2.0
    reject_threshold: int = 5
    quiet_s: float = 1.0
    recovery_accepts: int = 3
    count_unauthenticated: bool = False


@dataclass
class SafeModeController:
    cfg: SafeModeConfig = field(default_factory=SafeModeConfig)
    mode: Mode = Mode.NOMINAL

    def __post_init__(self):
        self._rejects: deque = deque()
        self._last_reject = -math.inf
        self._recovery_count = 0
        self._hold_started: float | None = None
        self.recovery_durations: list[float] = []
        self.transitions: list[tuple[float, str, str]] = []
        self.unauthenticated_rejects = 0

    def _enter(self, mode: Mode, now: float) -> None:
        if mode != self.mode:
            self.transitions.append((now, self.mode.value, mode.value))
            self.mode = mode

    def may_execute(self, kind: str) -> bool:
        return self.mode != Mode.SAFE_HOLD or kind in ("hold", "stop")

    def observe(self, decision, now: float, executed: bool) -> Mode:
        c = self.cfg
        if decision.accepted:
            if executed and self.mode == Mode.RECOVERY:
                self._recovery_count += 1
                if self._recovery_count >= c.recovery_accepts:
                    self._enter(Mode.NOMINAL, now)
                    if self._hold_started is not None:
                        self.recovery_durations.append(now - self._hold_started)
                    self._hold_started = None
        else:
            if decision.reason in UNAUTHENTICATED and not c.count_unauthenticated:
                self.unauthenticated_rejects += 1
                return self.mode
            self._last_reject = now
            self._rejects.append(now)
        while self._rejects and now - self._rejects[0] > c.reject_window_s:
            self._rejects.popleft()

        if not decision.accepted:
            must_hold = (
                self.mode == Mode.RECOVERY
                or decision.reason == Reason.UNSAFE_STATE
                or len(self._rejects) >= c.reject_threshold
            )
            if must_hold:
                if self.mode != Mode.SAFE_HOLD:
                    if self._hold_started is None:
                        self._hold_started = now
                    self._enter(Mode.SAFE_HOLD, now)
                self._recovery_count = 0
            elif self.mode == Mode.NOMINAL:
                self._enter(Mode.DEGRADED, now)

        if self.mode == Mode.DEGRADED and not self._rejects:
            self._enter(Mode.NOMINAL, now)
        if self.mode == Mode.SAFE_HOLD and now - self._last_reject >= c.quiet_s:
            self._enter(Mode.RECOVERY, now)
            self._recovery_count = 0
        return self.mode
