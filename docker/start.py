"""Supervise a single-container Sensu sandbox without systemd."""
import configparser
import os
import signal
import subprocess
import time
from pathlib import Path

import requests

ROOT = Path(__file__).resolve().parent
STATE = Path("/var/lib/scg-dev")
API = "http://127.0.0.1:8080"
children = []


def start(*command):
    process = subprocess.Popen(command)
    children.append(process)
    return process


def wait_for(description, predicate, timeout=90):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        for process in children:
            if process.poll() is not None:
                raise RuntimeError(f"{process.args[0]} exited with {process.returncode}")
        try:
            if predicate():
                return
        except (requests.RequestException, KeyError):
            pass
        time.sleep(1)
    raise RuntimeError(f"Timed out waiting for {description}")


def stop(signum=None, frame=None):
    raise SystemExit(0)


def main():
    STATE.mkdir(parents=True, exist_ok=True)
    (STATE / "ready").unlink(missing_ok=True)
    os.environ.setdefault("SENSU_BACKEND_CLUSTER_ADMIN_USERNAME", "admin")
    os.environ.setdefault("SENSU_BACKEND_CLUSTER_ADMIN_PASSWORD", "scg-dev-password")
    username = os.environ["SENSU_BACKEND_CLUSTER_ADMIN_USERNAME"]
    password = os.environ["SENSU_BACKEND_CLUSTER_ADMIN_PASSWORD"]
    start("sensu-backend", "start", "--config-file", str(ROOT / "backend.yml"))
    wait_for("backend HTTP listener", lambda: requests.get(API + "/health", timeout=2).ok)
    if not (STATE / "initialized").exists():
        subprocess.run(["sensu-backend", "init"], check=True, timeout=90)

    response = requests.get(API + "/auth", auth=(username, password), timeout=10)
    response.raise_for_status()
    bearer = {"Authorization": "Bearer " + response.json()["access_token"]}
    (STATE / "initialized").touch()
    key_file = STATE / "api-key"
    key = key_file.read_text().strip() if key_file.exists() else ""
    if not key or not requests.get(
        API + "/api/core/v2/namespaces", headers={"Authorization": f"Key {key}"},
        timeout=5,
    ).ok:
        response = requests.post(
            API + "/api/core/v2/apikeys", headers=bearer,
            json={"username": username}, timeout=10,
        )
        response.raise_for_status()
        key = response.headers["Location"].rstrip("/").rsplit("/", 1)[-1]
        key_file.write_text(key + "\n")
        key_file.chmod(0o600)
    headers = {"Authorization": f"Key {key}"}
    response = requests.put(
        API + "/api/core/v2/namespaces/dev", headers=headers,
        json={"name": "dev"}, timeout=10,
    )
    response.raise_for_status()
    subprocess.run([
        "sensuctl", "configure", "-n", "--url", API,
        "--username", username, "--password", password, "--namespace", "dev",
    ], check=True, timeout=30)

    config_path = STATE / "scg.conf"
    config = configparser.ConfigParser()
    if config_path.exists():
        config.read(config_path)
    else:
        config.read_dict({
            "GENERAL": {"webapi_url": "http://127.0.0.1:8000"},
            "dev": {
                "poem_url": "http://127.0.0.1:8000", "poem_token": "local-fixture",
                "webapi_token": "local-fixture", "metricprofiles": "SCG_DEV",
                "publish": "false", "namespace": "dev",
            },
        })
    config["GENERAL"]["sensu_url"] = API
    config["GENERAL"]["sensu_token"] = key
    with config_path.open("w") as output:
        config.write(output)
    config_path.chmod(0o600)
    link = Path("/etc/argo-scg/scg.conf")
    if not link.is_symlink():
        link.symlink_to(config_path)

    start("python3", str(ROOT / "fixtures.py"))
    start("sensu-agent", "start", "--config-file", str(ROOT / "agent.yml"))
    wait_for("fixture HTTP service", lambda: requests.get(
        "http://127.0.0.1:8000/probe/health", timeout=2,
    ).ok)
    wait_for("agent registration", lambda: requests.get(
        API + "/api/core/v2/namespaces/dev/entities/scg-dev-agent",
        headers=headers, timeout=2,
    ).ok)
    if not (STATE / "demo-loaded").exists():
        subprocess.run(["python3", str(ROOT / "sync.py")], check=True, timeout=90)
        (STATE / "demo-loaded").touch()
    (STATE / "ready").touch()
    print("SCG development environment ready. UI :3000; API :8080; namespace dev.")
    while True:
        for process in children:
            if process.poll() is not None:
                raise RuntimeError(f"{process.args[0]} exited with {process.returncode}")
        time.sleep(1)


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    try:
        main()
    finally:
        for process in reversed(children):
            if process.poll() is None:
                process.terminate()
        deadline = time.monotonic() + 20
        for process in children:
            try:
                process.wait(timeout=max(0.1, deadline - time.monotonic()))
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
