"""Run a real SCG sync against local fixtures, without optional asset checks."""
import configparser
import subprocess

import requests


def main():
    subprocess.run(["scg-reload.py", "-t", "dev"], check=True)
    config = configparser.ConfigParser()
    config.read("/etc/argo-scg/scg.conf")
    api = config["GENERAL"]["sensu_url"]
    headers = {"Authorization": "Key " + config["GENERAL"]["sensu_token"]}
    base = api + "/api/core/v2/namespaces/dev/checks/"
    # scg-reload always adds these checks, but their external Bonsai assets are
    # not part of this self-contained fixture example. Keep them unscheduled.
    for name in ("sensu.cpu.usage", "sensu.memory.usage"):
        response = requests.get(base + name, headers=headers, timeout=10)
        if response.status_code == 404:
            # Newer backends reject these checks when the asset is absent.
            continue
        response.raise_for_status()
        check = response.json()
        check["publish"] = False
        response = requests.put(base + name, headers=headers, json=check, timeout=10)
        response.raise_for_status()
    response = requests.get(base + "scg.dev.url", headers=headers, timeout=10)
    response.raise_for_status()
    print("Demo check configured:", response.json()["command"])


if __name__ == "__main__":
    main()
