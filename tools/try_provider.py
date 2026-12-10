"""Opt-in manual provider check using only synthetic incident data."""
import argparse
import json
import os
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from ai_engine.providers import select_provider


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--provider", choices=("gemini", "groq"), default="gemini")
    parser.add_argument("--confirm-network", action="store_true",
                        help="Send the synthetic incident to the selected external provider")
    args = parser.parse_args()
    if not args.confirm_network:
        parser.error("--confirm-network is required")
    os.environ["SECVANTA_AI_PROVIDER"] = args.provider
    provider = select_provider()
    if not provider.api_key:
        parser.error(f"{args.provider.upper()}_API_KEY is required")
    incident = {
        "id": "INC-SYNTHETIC", "status": "New", "severity": "MEDIUM",
        "risk_score": 40, "entities": {"ips": ["192.0.2.1"]}, "mitre": [],
        "alerts": [{
            "alert_type": "synthetic_example", "severity": "MEDIUM",
            "source_ip": "192.0.2.1", "description": "Synthetic demo event",
            "mitre_id": "", "evidence": [{"raw_log": "Synthetic normal example"}],
        }],
    }
    print(json.dumps(provider.analyze(incident), indent=2))


if __name__ == "__main__":
    main()
