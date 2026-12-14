"""Verify real backend/agent execution for both URL argument paths."""
import configparser
import time

import requests

from argo_scg.sensu import Sensu

config = configparser.ConfigParser()
config.read("/etc/argo-scg/scg.conf")
api = config["GENERAL"]["sensu_url"]
key = config["GENERAL"]["sensu_token"]
headers = {"Authorization": f"Key {key}"}
base = api + "/api/core/v2/namespaces/dev"
sensu = Sensu(url=api, token=key, namespaces={"dev": ["dev"]})
started = time.time()
response = requests.post(
    base + "/checks/scg.dev.url/execute", headers=headers,
    json={"check": "scg.dev.url"}, timeout=5,
)
response.raise_for_status()
for host, path in (("fallback", "health"), ("override", "override")):
    entity = f"scg.dev.http__{host}.local_endpoint-id"
    expected_url = f"http://127.0.0.1:8000/probe/{path}"
    command, _ = sensu.get_check_run(entity=entity, check="scg.dev.url", namespace="dev")
    assert command.endswith("--url " + expected_url), command
    deadline = time.monotonic() + 45
    while time.monotonic() < deadline:
        response = requests.get(base + f"/events/{entity}/scg.dev.url", headers=headers, timeout=5)
        if response.ok:
            check = response.json()["check"]
            if check["issued"] >= int(started):
                assert check["status"] == 0, check["output"]
                assert "--url " + expected_url in check["output"], check["output"]
                print(entity + ": " + check["output"].strip())
                break
        time.sleep(1)
    else:
        raise RuntimeError(f"No fresh event for {entity}")
print("Backend, agent, SCG generation, local substitution, and probe execution passed.")
