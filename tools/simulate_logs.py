"""Append synthetic SSH and Apache records inside the live log directory."""
import argparse
from datetime import datetime, timezone
import ipaddress
import math
import os
from pathlib import Path
import random
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from live.tailer import _open_file, validate_path


SCENARIOS = ("normal", "ssh_bruteforce", "web_scan", "sqli_probe", "password_spray")


def make_line(scenario, index, rng, now):
    ip = "192.0.2.100"
    stamp = now.astimezone(timezone.utc)
    if scenario == "normal":
        ip = str(ipaddress.IPv6Address(int(ipaddress.IPv6Address("2001:db8::")) + index + 1))
        if index % 2 == 0:
            return (f"{stamp.strftime('%Y-%m-%dT%H:%M:%SZ')} demo sshd[{1000 + index}]: "
                    f"Accepted publickey for user{index} from {ip} port {rng.randrange(40000, 60000)} ssh2")
        path, status = f"/health?request={index}", 200
    elif scenario in ("ssh_bruteforce", "password_spray"):
        user = f"user{index}" if scenario == "password_spray" else "admin"
        return (f"{stamp.strftime('%Y-%m-%dT%H:%M:%SZ')} demo sshd[{1000 + index}]: "
                f"Failed password for {user} from {ip} port {rng.randrange(40000, 60000)} ssh2")
    elif scenario == "web_scan":
        path, status = f"/missing-{index}", 404
    elif scenario == "sqli_probe":
        path, status = f"/search?q=1%20UNION%20SELECT%20password&request={index}", 403
    else:
        raise ValueError(f"Unknown scenario: {scenario}")
    apache_stamp = stamp.strftime("%d/%b/%Y:%H:%M:%S +0000")
    return f'{ip} - - [{apache_stamp}] "GET {path} HTTP/1.1" {status} 123 "-" "SecVanta-Simulator/1.0"'


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--file", default="simulated.log", help="Relative filename inside SECVANTA_LIVE_LOG_DIR")
    parser.add_argument("--scenario", choices=SCENARIOS, default="normal")
    parser.add_argument("--seed", type=int, default=0)
    parser.add_argument("--rate", type=float, default=1.0, help="Lines per second")
    parser.add_argument("--count", type=int, default=0, help="Number of lines (0 runs until interrupted)")
    args = parser.parse_args(argv)
    if not math.isfinite(args.rate) or args.rate <= 0 or args.count < 0:
        parser.error("--rate must be positive and --count must be non-negative")
    root = os.getenv("SECVANTA_LIVE_LOG_DIR")
    if not root or not os.path.isdir(root):
        parser.error("SECVANTA_LIVE_LOG_DIR must name an existing directory")
    root = os.path.realpath(root)
    try:
        validate_path(root, args.file)
        stream, _ = _open_file(root, args.file, append=True)
    except (OSError, ValueError) as exc:
        parser.error(str(exc))
    rng = random.Random(args.seed)
    with stream:
        index = 0
        while not args.count or index < args.count:
            stream.write(make_line(args.scenario, index, rng, datetime.now(timezone.utc)) + "\n")
            stream.flush()
            index += 1
            if not args.count or index < args.count:
                time.sleep(1 / args.rate)


if __name__ == "__main__":
    main()
