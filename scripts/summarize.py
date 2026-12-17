"""Summarize results/*.json: rates and medians with percentile-bootstrap 95% CIs over seeds."""
import json
import pathlib
import random
import statistics
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
ORDER = ["no_attack", "replay", "forgery", "delay", "compromised", "all"]
ROWS = [("none", "default"), ("sig", "default"), ("sig_fresh_deadline", "default"),
        ("full", "default"), ("full", "count_unauthenticated")]
B = 2000


def boot_ci(samples, stat):
    rng = random.Random(0)
    n = len(samples)
    est = stat(samples)
    stats = sorted(stat([samples[rng.randrange(n)] for _ in range(n)]) for _ in range(B))
    return est, stats[int(0.025 * B)], stats[int(0.975 * B)]


def fmt(est, lo, hi, pct=False):
    if est != est:  # NaN
        return "n/a"
    k = 100 if pct else 1
    return f"{est * k:.1f} [{lo * k:.1f}, {hi * k:.1f}]" if pct else f"{est:.2f} [{lo:.2f}, {hi:.2f}]"


def main():
    print("| Scenario | Config | Mission success % | Completion s (median) | Unsafe-accept % of attacker cmds | Unsafe executed / run | Legit deadline-miss % | Median latency ms | Gate median us | Holds | Mean recovery s |")
    print("|---|---|---|---|---|---|---|---|---|---|---|")
    for scen in ORDER:
        rows = json.loads((ROOT / "results" / f"{scen}.json").read_text())
        for cfg, variant in ROWS:
            rs = [r for r in rows if r["config"] == cfg and r["variant"] == variant]
            if not rs:
                continue
            succ = [1.0 if r["mission_success"] else 0.0 for r in rs]
            ms = boot_ci(succ, statistics.fmean)
            mal_t = sum(r["mal_total"] for r in rs)
            mal_e = sum(r["mal_executed"] for r in rs)
            unsafe_rate = (mal_e / mal_t) if mal_t else float("nan")
            unsafe_run = statistics.fmean(r["unsafe_executed"] for r in rs)
            leg_t = sum(r["legit_total"] for r in rs)
            leg_m = sum(r["legit_missed"] for r in rs)
            lat = [r["latency_median_s"] for r in rs if r["latency_median_s"] == r["latency_median_s"]]
            lat_est, lat_lo, lat_hi = boot_ci(lat, statistics.median) if lat else (float("nan"),) * 3
            gate = statistics.median(r["gate_median_us"] for r in rs if r["gate_median_us"] == r["gate_median_us"])
            recs = [d for r in rs for d in r["recovery_durations_s"]]
            holds = len(recs)
            rec = f"{statistics.fmean(recs):.1f}" if recs else "n/a"
            label = cfg if variant == "default" else "full + count unauth."
            comp = [r["completion_time_s"] for r in rs if r["completion_time_s"] == r["completion_time_s"]]
            comp_s = f"{statistics.median(comp):.1f} (n={len(comp)})" if comp else "not completed"
            print(f"| {scen} | {label} | {fmt(*ms, pct=True)} | {comp_s} | {unsafe_rate*100:.1f} | {unsafe_run:.1f} | "
                  f"{leg_m / leg_t * 100:.1f} | {fmt(lat_est*1e3, lat_lo*1e3, lat_hi*1e3)} | {gate:.0f} | {holds} | {rec} |")


if __name__ == "__main__":
    main()
