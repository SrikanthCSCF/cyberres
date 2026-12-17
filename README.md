# cyberres: deadline-aware, cyber-resilient command gating for robots

Research prototype for the PhD project on post-quantum trust enforcement for emergency
robotics. The authorization gate decides, per command, whether to execute it, using
authenticity (ML-DSA-65, FIPS 204), permission, freshness, deadline feasibility, and
robot-state safety. A predefined safe-behaviour state machine governs what the robot does
when normal execution cannot be trusted.

## Status (milestone M1)

Done and tested:
- `cyberres/envelope.py`: canonical signed commands, wire format, ML-DSA-65 sign and verify.
- `cyberres/gate.py`: deterministic authorization gate with per-check ablation flags.
- `cyberres/safe_mode.py`: NOMINAL / DEGRADED / SAFE_HOLD / RECOVERY state machine.
- `cyberres/scenario.py`: seeded planner traffic and four attack injectors (replay,
  forgery, delay, compromised agent). Ground truth is labelled by source.
- `cyberres/sim.py`: discrete-time point-robot simulator with event-stamped decisions.
- 34 tests (`PYTHONPATH=. pytest tests`), all passing.
- Benchmark: `scripts/run_matrix.py` per scenario, `scripts/summarize.py` for CIs.

Not yet done:
- ROS 2 nodes. ROS 2 Jazzy and Gazebo Harmonic are installed (RoboStack, see below) and
  verified (rclpy imports; headless `gz sim` runs), but the gate is not yet a ROS 2 node.
- Gazebo physics. The benchmark uses a point-mass kinematic model, not a Gazebo robot.
- Live LLM planner. Traffic is scripted, which keeps runs reproducible.

## Environment

- Ubuntu 24.04, Python 3.12, 1 vCPU. Timings in `results/` are from this machine only.
- ROS 2 Jazzy via RoboStack (conda-forge channel), not apt, because packages.ros.org was
  unreachable from the sandbox.
- ML-DSA via the `pqcrypto` wheel (ML-DSA-65: public key 1952 B, secret key 4032 B,
  signature 3309 B). Measured here: sign median ~8.7 ms, verify median ~0.19 ms.

## Run

    export PYTHONPATH=$PWD
    python -m pytest -q tests
    python scripts/run_matrix.py --scenario all --seeds 20 --sensitivity
    python scripts/summarize.py

## Version history

- `results_v1_no_budget/`: first benchmark, without a time budget and with an ordered route
  ending at START. Superseded: mission success was uninformative, and the route ending at
  START made completion time wrong. Kept only for transparency.
- `results/`: current benchmark (route ends at (2, 5); completion time and budget added).

## Modelling decisions to review

1. Unauthenticated rejections (bad signature, unknown agent, malformed) do not drive the
   safe-mode state machine. Counting them lets a forgery flood hold the robot indefinitely
   (see `all / full + count unauth.` in `results/SUMMARY.md`: 10% mission success).
2. Ground truth "unsafe executed" = executed AND (attacker-sourced OR executed after its
   deadline OR violates the safety predicate). Replayed waypoints count as unsafe even when
   they are not physically hazardous. This is a definitional choice and should be stated in
   any paper.
3. Replay storms prevent recovery because authenticated replays keep resetting the quiet
   timer. Recovery parameters (quiet_s, reject_threshold) are not yet tuned or swept.
4. Mission success now requires every route waypoint to be reached within a fixed budget
   (MISSION_BUDGET_S = 40 s, set from the nominal route of about 24 s before results were
   inspected). Waypoint order is not required. Mission success still saturates at 100% for
   most configurations, so the completion-time column is the more informative measure.
   Sensitivity to the budget should be reported in the paper.
5. The safety predicate is shared between the gate and the ground-truth labeller. Compromised
   commands are labelled malicious by construction, so the headline result does not depend on
   this, but it is not an independent check.

## Layout

    cyberres/   library (envelope, gate, safe_mode, scenario, sim)
    tests/      unit and integration tests
    scripts/    run_matrix.py, summarize.py
    results/    per-scenario JSON and SUMMARY.md
