"""Evaluate synthetic simulator scenarios through an isolated live pipeline."""
import argparse
from datetime import datetime, timedelta, timezone
import os
from pathlib import Path
import random
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from ai_engine.anomaly import AnomalyCore
from collectors.mixed import parse_mixed_log_text
from config import settings
from database import store
from intelligence import intel
import live.anomaly as live_ml
from live.tailer import LogTailer
from tools import simulate_logs as simulator


START = datetime(2026, 1, 2, 12, 0, 10, tzinfo=timezone.utc)
MAX_SCENARIO_LINES = 1000


def _scenario_lines(scenario, start):
    rng = random.Random(42)
    if scenario == "normal":
        return [(start + timedelta(minutes=index), simulator.make_line(scenario, index, rng, start + timedelta(minutes=index)))
                for index in range(3)]
    if scenario == "low_and_slow":
        interval = simulator.low_and_slow_interval()
        return [(stamp, simulator.make_line(scenario, index, rng, stamp))
                for index in range(3)
                for stamp in [start + timedelta(seconds=index * interval)]]
    counts = {
        "ssh_bruteforce": settings.ssh_brute_force_threshold,
        "web_scan": settings.apache_404_threshold,
        "sqli_probe": 1,
        "password_spray": settings.ssh_password_spray_threshold,
        "prompt_injection": 3,
    }
    count = counts[scenario]
    if not 1 <= count <= MAX_SCENARIO_LINES:
        raise ValueError(f"{scenario} requires a threshold between 1 and {MAX_SCENARIO_LINES}")
    return [(start, simulator.make_line(scenario, index, rng, start)) for index in range(count)]


def _seed_lines(core, lines):
    events, errors, _, _, _, _ = parse_mixed_log_text("\n".join(lines))
    if errors or len(events) != len(lines):
        raise ValueError(f"simulator produced invalid records: {errors}")
    for source, ip in sorted({(event["event_type"], event["source_ip"]) for event in events}):
        core.seed_baseline(ip, source=source)
        if core.status(source, ip)["warmup_progress"] != 1:
            raise ValueError(f"unable to warm synthetic baseline for {source}/{ip}")


def evaluate_scenario(scenario, root):
    """Run one scenario in this standalone process; return measured alert data."""
    root = Path(root)
    root.mkdir(parents=True, exist_ok=True)
    if (root / "evaluation.sqlite3").exists():
        raise ValueError("evaluation database already exists")
    previous_db, previous_json = store.DB_PATH, store.JSON_PATH
    previous_core = live_ml._core
    previous_intel = intel.VT_KEY, intel.ABUSE_KEY
    previous_datetime = simulator.datetime
    clock = [START]
    store.DB_PATH = str(root / "evaluation.sqlite3")
    store.JSON_PATH = str(root / "no-legacy-data.json")
    intel.VT_KEY = intel.ABUSE_KEY = ""
    core = AnomalyCore(clock=lambda: clock[0])
    live_ml._core = core
    path = root / "events.log"
    first_detection = None

    class EvaluationDateTime(datetime):
        @classmethod
        def now(cls, tz=None):
            return clock[0].astimezone(tz) if tz else clock[0].replace(tzinfo=None)

    def poll(tailer):
        nonlocal first_detection
        while True:
            result = tailer.poll_once()
            if first_detection is None and store.get_alerts(limit=1):
                first_detection = (clock[0] - START).total_seconds()
            if not any(item["lines_read"] for item in result):
                break

    try:
        simulator.datetime = EvaluationDateTime
        marker_rng = random.Random(42)
        marker = simulator.make_line("normal", 999, marker_rng, START)
        if scenario == "rotation_demo":
            seed_lines = [simulator.make_line("normal", index, random.Random(42), START)
                          for index in (0, 2, 4, 202)]
            seed_lines += [simulator.make_line("ssh_bruteforce", 0, random.Random(42), START), marker]
            _seed_lines(core, seed_lines)
            for ip in ("192.0.2.201", "192.0.2.202"):
                core.seed_baseline(ip, source="ssh_login")
            tailer = LogTailer([{"path": path.name, "source": "auto"}], root=str(root))
            try:
                for stage in range(1, 6):
                    simulator.rotation_step(str(root), path.name, stage, 42)
                    poll(tailer)
                clock[0] = START.replace(second=0) + timedelta(minutes=1, seconds=1)
                marker = simulator.make_line("normal", 999, marker_rng, clock[0])
                simulator.append_lines(str(root), path.name, [marker])
                poll(tailer)
            finally:
                tailer.close()
        else:
            lines = _scenario_lines(scenario, START)
            _seed_lines(core, [line for _, line in lines] + [marker])
            path.touch()
            tailer = LogTailer([{"path": path.name, "source": "auto"}], root=str(root))
            try:
                for timestamp, line in lines:
                    clock[0] = timestamp
                    simulator.append_lines(str(root), path.name, [line])
                    poll(tailer)
                clock[0] = lines[-1][0].replace(second=0, microsecond=0) + timedelta(minutes=1, seconds=1)
                marker = simulator.make_line("normal", 999, marker_rng, clock[0])
                simulator.append_lines(str(root), path.name, [marker])
                poll(tailer)
            finally:
                tailer.close()
        alerts = store.get_alerts(limit=1000)
        return {
            "scenario": scenario,
            "rules": any(alert["detection_source"] == "rule" for alert in alerts),
            "ml": any(alert["detection_source"] == "ml" for alert in alerts),
            "time_seconds": first_detection,
            "false_ml": sum(alert["detection_source"] == "ml" for alert in alerts) if scenario == "normal" else None,
            "alerts": alerts,
        }
    finally:
        simulator.datetime = previous_datetime
        live_ml._core = previous_core
        intel.VT_KEY, intel.ABUSE_KEY = previous_intel
        store.DB_PATH, store.JSON_PATH = previous_db, previous_json


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--scenario", choices=simulator.SCENARIOS, help="Evaluate one scenario instead of all")
    args = parser.parse_args(argv)
    scenarios = [args.scenario] if args.scenario else simulator.SCENARIOS
    print("Synthetic evaluation only; no accuracy claims. Detection time is simulated event time.")
    print(f"{'Scenario':<20} {'Rules':<6} {'ML':<4} {'Time to detect':<16} {'Normal false ML'}")
    results = []
    with tempfile.TemporaryDirectory(prefix="secvanta-evaluation-") as directory:
        for scenario in scenarios:
            try:
                result = evaluate_scenario(scenario, Path(directory) / scenario)
            except (ValueError, OSError) as exc:
                parser.exit(1, f"Evaluation failed for {scenario}: {exc}\n")
            results.append(result)
            elapsed = "-" if result["time_seconds"] is None else f"{result['time_seconds']:g}s"
            false_ml = "-" if result["false_ml"] is None else str(result["false_ml"])
            print(f"{scenario:<20} {'Y' if result['rules'] else 'N':<6} "
                  f"{'Y' if result['ml'] else 'N':<4} {elapsed:<16} {false_ml}")
    failures = [result["scenario"] for result in results if
                (result["scenario"] == "normal" and (result["rules"] or result["ml"]))
                or (result["scenario"] == "low_and_slow" and (result["rules"] or not result["ml"]))]
    if failures:
        parser.exit(1, f"Scenario requirements not met: {', '.join(failures)}\n")


if __name__ == "__main__":
    main()
