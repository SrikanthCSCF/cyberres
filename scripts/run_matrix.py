"""Run the configuration matrix for one scenario across seeds. Writes results/<scenario>.json."""
import argparse
import json
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

from cyberres.safe_mode import SafeModeConfig  # noqa: E402
from cyberres.scenario import ATTACKS, build_scenario  # noqa: E402
from cyberres.sim import run  # noqa: E402

SCENARIOS = {
    "no_attack": (),
    "replay": ("replay",),
    "forgery": ("forgery",),
    "delay": ("delay",),
    "compromised": ("compromised",),
    "all": ATTACKS,
}
CONFIGS = ["none", "sig", "sig_fresh_deadline", "full"]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--scenario", required=True, choices=list(SCENARIOS))
    ap.add_argument("--seeds", type=int, default=20)
    ap.add_argument("--sensitivity", action="store_true",
                    help="also run full gate with unauthenticated rejects counted (ablation)")
    args = ap.parse_args()

    rows = []
    for seed in range(args.seeds):
        events = build_scenario(seed, SCENARIOS[args.scenario])
        for cfg in CONFIGS:
            r = run(cfg, events)
            r.update(seed=seed, scenario=args.scenario, variant="default")
            rows.append(r)
        if args.sensitivity:
            r = run("full", events, safe_mode_cfg=SafeModeConfig(count_unauthenticated=True))
            r.update(seed=seed, scenario=args.scenario, variant="count_unauthenticated")
            rows.append(r)

    out = pathlib.Path(__file__).resolve().parents[1] / "results" / f"{args.scenario}.json"
    out.write_text(json.dumps(rows, indent=1))
    print(f"wrote {len(rows)} rows to {out}")


if __name__ == "__main__":
    main()
