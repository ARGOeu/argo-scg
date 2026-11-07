"""Check authenticated backend access and a recent agent keepalive."""
import json
import time
from pathlib import Path

import requests


def main():
    if not Path("/var/lib/scg-dev/ready").exists():
        raise RuntimeError("development environment has not finished bootstrapping")
    token = Path("/var/lib/scg-dev/api-key").read_text().strip()
    response = requests.get(
        "http://127.0.0.1:8080/api/core/v2/namespaces/dev/entities/scg-dev-agent",
        headers={"Authorization": f"Key {token}"}, timeout=3,
    )
    response.raise_for_status()
    entity = response.json()
    if entity["entity_class"] != "agent" or time.time() - entity["last_seen"] > 60:
        raise RuntimeError("Sensu agent is not connected or its keepalive is stale")
    response = requests.get("http://127.0.0.1:8000/probe/health", timeout=3)
    response.raise_for_status()
    print(json.dumps({"backend": "ok", "agent": entity["metadata"]["name"]}))


if __name__ == "__main__":
    main()
