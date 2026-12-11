"""Smoke-test live ingestion against a running SecVanta instance."""
import argparse
import base64
import ipaddress
import json
import os
from pathlib import Path
import subprocess
import sys
import time
from typing import Any, Callable, Protocol
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen
from uuid import UUID, uuid4

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from config import get_env, settings


class SmokeTestError(RuntimeError):
    """Raised when a live smoke-test assertion or API request fails."""


class APIRequester(Protocol):
    def request(self, method: str, path: str, body: dict[str, Any] | None = None) -> dict[str, Any]:
        ...


class LiveAPI:
    def __init__(self, base_url: str, username: str, password: str):
        self.base_url = base_url.rstrip("/") + "/"
        token = base64.b64encode(f"{username}:{password}".encode()).decode("ascii")
        self.headers = {"Authorization": f"Basic {token}", "Accept": "application/json"}

    def request(self, method: str, path: str, body: dict[str, Any] | None = None) -> dict[str, Any]:
        data = json.dumps(body).encode() if body is not None else None
        headers = dict(self.headers)
        if body is not None:
            headers["Content-Type"] = "application/json"
        request = Request(self.base_url + path.lstrip("/"), data=data, method=method, headers=headers)
        try:
            with urlopen(request, timeout=10) as response:
                result = json.loads(response.read())
        except HTTPError as exc:
            detail = exc.read().decode("utf-8", errors="replace")
            raise SmokeTestError(f"{method} {path} returned HTTP {exc.code}: {detail}") from exc
        except URLError as exc:
            raise SmokeTestError(f"Unable to reach {self.base_url}: {exc.reason}") from exc
        except TimeoutError as exc:
            raise SmokeTestError(f"Timed out requesting {method} {path}") from exc
        except json.JSONDecodeError as exc:
            raise SmokeTestError(f"{method} {path} returned invalid JSON") from exc
        if not isinstance(result, dict):
            raise SmokeTestError(f"{method} {path} returned a non-object JSON response")
        return result


Simulator = Callable[[str, str, int, int], None]


def assert_no_alerts(items: list[dict[str, Any]], before: int, after: int) -> None:
    if items or after != before:
        found = [item.get("alert", {}).get("alert_type", "unknown") for item in items]
        raise SmokeTestError(
            f"Normal traffic created alerts (counter {before} -> {after}; feed types: {found})"
        )


def has_expected_brute_force(items: list[dict[str, Any]]) -> bool:
    return any(item.get("alert", {}).get("alert_type") == "brute_force" for item in items)


def _feed_cursor(api: APIRequester) -> int:
    cursor = 0
    while True:
        page = api.request("GET", f"/api/live/feed?since={cursor}")
        items = page.get("items", [])
        if not items:
            return int(page.get("next_id", cursor))
        next_cursor = int(page.get("next_id", cursor))
        if next_cursor <= cursor:
            raise SmokeTestError("Live feed cursor did not advance while reading existing entries")
        cursor = next_cursor
        if len(items) < 100:
            return cursor


def _wait_for_lines(
    api: APIRequester,
    cursor: int,
    target_lines: int,
    timeout: float,
    poll_interval: float,
    expected_alert: bool = False,
) -> tuple[dict[str, Any], list[dict[str, Any]], int]:
    deadline = time.monotonic() + timeout
    new_items: list[dict[str, Any]] = []
    status: dict[str, Any] = {}
    while time.monotonic() < deadline:
        status = api.request("GET", "/api/live/status")
        if status.get("last_error"):
            raise SmokeTestError(f"Live monitoring stopped with an error: {status['last_error']}")
        page = api.request("GET", f"/api/live/feed?since={cursor}")
        items = page.get("items", [])
        new_items.extend(items)
        cursor = int(page.get("next_id", cursor))
        lines_arrived = int(status.get("lines_processed", 0)) >= target_lines
        alert_arrived = not expected_alert or has_expected_brute_force(new_items)
        if lines_arrived and alert_arrived:
            return status, new_items, cursor
        time.sleep(poll_interval)
    condition = "the brute-force alert" if expected_alert else f"{target_lines} processed lines"
    raise SmokeTestError(f"Timed out waiting for {condition}; last status: {status}")


def run_smoke(
    api: APIRequester,
    run_simulator: Simulator,
    brute_force_threshold: int,
    timeout: float = 45,
    poll_interval: float = 0.5,
    seed: int = 42,
) -> dict[str, Any]:
    if brute_force_threshold < 1:
        raise SmokeTestError("SSH brute-force threshold must be positive")
    previous_status = api.request("GET", "/api/live/status")
    if previous_status.get("running"):
        raise SmokeTestError("Stop existing live monitoring before running the smoke test")
    previous_files = [
        {"path": item["path"], "source": item["source"]}
        for item in previous_status.get("files", [])
    ]
    cursor = _feed_cursor(api)
    filename = f"live-smoke-{uuid4().hex}.log"
    configured = False

    try:
        api.request("PUT", "/api/live/config", {"files": [{"path": filename, "source": "auto"}]})
        configured = True
        api.request("POST", "/api/live/start")
        baseline = api.request("GET", "/api/live/status")
        normal_count = max(10, brute_force_threshold)

        run_simulator("normal", filename, normal_count, seed)
        normal_status, normal_items, cursor = _wait_for_lines(
            api, cursor, int(baseline["lines_processed"]) + normal_count, timeout, poll_interval
        )
        assert_no_alerts(
            normal_items,
            int(baseline["alerts_created"]),
            int(normal_status["alerts_created"]),
        )

        attack_baseline = normal_status
        run_simulator("ssh_bruteforce", filename, brute_force_threshold, seed)
        attack_status, attack_items, _ = _wait_for_lines(
            api,
            cursor,
            int(attack_baseline["lines_processed"]) + brute_force_threshold,
            timeout,
            poll_interval,
            expected_alert=True,
        )
        if not has_expected_brute_force(attack_items):
            raise SmokeTestError("SSH brute-force traffic did not create a brute_force alert")
        if int(attack_status["alerts_created"]) <= int(attack_baseline["alerts_created"]):
            raise SmokeTestError("SSH brute-force feed alert did not increase the alert counter")
        return {
            "filename": filename,
            "normal_lines": normal_count,
            "brute_force_lines": brute_force_threshold,
            "brute_force_alert": "brute_force",
        }
    finally:
        if configured:
            current_status = api.request("GET", "/api/live/status")
            if current_status.get("running"):
                api.request("POST", "/api/live/stop")
            api.request("PUT", "/api/live/config", {"files": previous_files})


def _run_simulator(scenario: str, filename: str, count: int, seed: int) -> None:
    script = Path(__file__).with_name("simulate_logs.py")
    run_id = Path(filename).stem.rsplit("-", 1)[-1]
    try:
        run_uuid = UUID(hex=run_id)
    except ValueError as exc:
        raise SmokeTestError("Smoke-test filename has an invalid run identifier") from exc
    source_ip = str(ipaddress.IPv6Address(
        int(ipaddress.IPv6Address("2001:db8::")) | (run_uuid.int & ((1 << 96) - 1))
    ))
    try:
        subprocess.run(
            [
                sys.executable, str(script), "--file", filename, "--scenario", scenario,
                "--seed", str(seed), "--rate", "1000", "--count", str(count),
                "--source-ip", source_ip,
            ],
            check=True,
            capture_output=True,
            text=True,
            timeout=30,
        )
    except subprocess.CalledProcessError as exc:
        detail = exc.stderr.strip() or exc.stdout.strip() or str(exc)
        raise SmokeTestError(f"Simulator scenario {scenario} failed: {detail}") from exc
    except subprocess.TimeoutExpired as exc:
        raise SmokeTestError(f"Simulator scenario {scenario} timed out") from exc


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--base-url",
        default=os.getenv("SECVANTA_BASE_URL", "http://127.0.0.1:8000"),
        help="Application base URL (default: SECVANTA_BASE_URL or localhost)",
    )
    parser.add_argument("--username", default=get_env("USERNAME"))
    parser.add_argument("--password", default=get_env("PASSWORD"))
    parser.add_argument("--timeout", type=float, default=45, help="Seconds to wait for each scenario")
    args = parser.parse_args(argv)
    if not args.username or not args.password:
        parser.error("provide --username/--password or set SECVANTA_USERNAME/SECVANTA_PASSWORD")
    if args.timeout <= 0:
        parser.error("--timeout must be positive")

    try:
        result = run_smoke(
            LiveAPI(args.base_url, args.username, args.password),
            _run_simulator,
            settings.ssh_brute_force_threshold,
            timeout=args.timeout,
        )
    except (SmokeTestError, OSError, ValueError) as exc:
        print(f"FAIL: live smoke test: {exc}", file=sys.stderr)
        return 1

    print(f"PASS: normal traffic ({result['normal_lines']} lines) created zero alerts")
    print(
        f"PASS: ssh_bruteforce ({result['brute_force_lines']} lines) created "
        f"{result['brute_force_alert']} within {args.timeout:g}s"
    )
    print(f"Smoke test passed; generated live log: {result['filename']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
