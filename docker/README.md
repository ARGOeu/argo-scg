# Rocky 9 Sensu development environment

A single Rocky Linux 9 container runs Sensu backend, Sensu agent, and a local
POEM/WebAPI fixture server. `sensuctl` and the ARGO-SCG commands are available
inside the container. Compose mounts this checkout read-only at `/workspace`,
so source edits made on the host are immediately available inside the container.

```text
Host browser / curl
    |
    +-- localhost:3000 --> Sensu web UI
    +-- localhost:8080 --> Sensu HTTP API
    +-- localhost:8081 --> Sensu agent WebSocket API

Rocky 9 container
    |
    +-- sensu-backend <------ sensu-agent (scg-dev-agent, namespace dev)
    |       ^                        |
    |       |                        +-- executes generated checks
    |       |
    +-- scg-reload.py
    |       |
    |       +-- local POEM/WebAPI fixtures (127.0.0.1:8000)
    |
    +-- /workspace --> live repository checkout
```

## Start

From the repository root:

```sh
cd docker
# Optional: copy .env.example to .env and change credentials or host ports.
docker compose up --build -d --wait
```

Docker Engine and the Compose plugin are required. The first build downloads
Rocky packages and Sensu RPMs from the official `sensu/stable` repository.
Build arguments can select a Sensu version through `SENSU_VERSION`; leaving it
empty installs the current stable backend, agent, and CLI packages.

Open <http://localhost:3000> and select namespace `dev`.

Default login:

- Username: `admin`
- Password: `scg-dev-password`

Host ports are bound to `127.0.0.1`. The example uses HTTP and development
credentials. Agent communication stays on the container's loopback interface;
embedded etcd ports are not published. No systemd or privileged container is
needed. The processes run as root inside this development container, including
the probes.

The entrypoint initializes the backend, creates an API key and namespace, starts
the agent, waits for its registration, and loads the demo on the first start.
It supervises all three long-running processes and shuts them down on SIGTERM.
Health checks require a recent agent keepalive and a working fixture server.

## Verify and inspect

Run these commands from `docker/`:

```sh
docker compose ps
docker compose logs --tail=100 sensu
docker compose exec sensu sensu-backend version
docker compose exec sensu sensu-agent version
docker compose exec sensu sensuctl entity list --namespace dev
docker compose exec sensu sensuctl check list --namespace dev
docker compose exec sensu python3 /workspace/docker/smoke.py
docker compose exec sensu sensuctl event list --namespace dev
```

The smoke check requests actual execution by the agent and verifies successful
events for both a URL override and a topology fallback. It also verifies command
substitution through `Sensu.get_check_run()`, the code used by `scg-run-check`.

```text
scg.dev.http__fallback.local_endpoint-id
    --> --url http://127.0.0.1:8000/probe/health

scg.dev.http__override.local_endpoint-id
    --> --url http://127.0.0.1:8000/probe/override
```

The probe is a small local HTTP check, not the production B2SHARE probe. It
requires `--url`, performs an HTTP request, and reports the exact argument it
received. The generated metric `scg.dev.url` runs once per minute.

Try local command resolution and ad-hoc execution:

```sh
docker compose exec sensu scg-run-check -t dev -c scg.dev.url \
  -e scg.dev.http__fallback.local_endpoint-id

docker compose exec sensu scg-run-check -t dev -c scg.dev.url \
  -e scg.dev.http__override.local_endpoint-id --execute
```

Get a shell or run the unit tests:

```sh
docker compose exec sensu bash
docker compose exec -w /tmp sensu python3 -m unittest discover -s /workspace/tests
```

Python imports are directed through `/opt/scg-source/argo_scg`, a symlink to
`/workspace/modules`. No untracked `argo_scg` symlink is required in the host
checkout. Command wrappers execute the scripts from the live checkout, including
scripts whose host executable bit is not set.

The unit tests run from `/tmp` because some tests create temporary configuration
files in their working directory and the checkout mount is read-only.

## Edit fixtures and synchronize

The fixture service reads JSON files for each request; editing these files on the
host does not require a restart:

| File under `docker/fixtures/` | POEM/WebAPI response |
| --- | --- |
| `metrics.json` | Metric configurations |
| `profiles.json` | Metric profiles |
| `endpoints.json` | Topology endpoints |
| `groups.json` | Topology group mapping |
| `overrides.json` | Global, host attribute, and metric parameter overrides |
| `default-ports.json` | Default ports |

The fixture service wraps WebAPI responses in `{"data": ...}` and returns POEM
responses directly, as expected by the existing clients. It ignores API tokens
and query filters; it is a local fixture service rather than a full POEM/WebAPI
implementation.

After changing fixtures or generator code:

```sh
docker compose exec sensu python3 /workspace/docker/sync.py
docker compose exec sensu python3 /workspace/docker/smoke.py
```

`sync.py` runs the real `scg-reload.py -t dev` command. It then disables scheduling
for `sensu.cpu.usage` and `sensu.memory.usage` if present. SCG attempts to create
these checks, but they require external Bonsai runtime assets that are not
installed in this example; newer backends reject them while those assets are
absent.
The demo URL check remains scheduled. This keeps the default demo independent
of external probe downloads.

You can also invoke SCG directly:

```sh
docker compose exec sensu scg-reload.py -t dev
```

A direct sync may re-enable the CPU and memory checks. Install their corresponding
Sensu assets if you want to run them, or use `sync.py` to leave them unscheduled.

Startup seeds the demo once. Subsequent restarts preserve your Sensu changes.
Use `sync.py` whenever you want to reapply the fixtures. Changes to the startup
or agent configuration files require a container restart. Dockerfile changes
require a rebuild.

## Configuration and API access

Generated configuration is `/etc/argo-scg/scg.conf`, a symlink to
`/var/lib/scg-dev/scg.conf`. The generated API key is stored at
`/var/lib/scg-dev/api-key`. Both are readable only by root inside the container.
Neither is written into the checkout or baked into the image.

```sh
docker compose exec sensu cat /etc/argo-scg/scg.conf
docker compose exec sensu sensuctl config view
```

Use the key with the host API, for example:

```sh
key=$(docker compose exec -T sensu cat /var/lib/scg-dev/api-key)
curl -H "Authorization: Key $key" \
  http://127.0.0.1:8080/api/core/v2/namespaces/dev/entities
```

To use real POEM/WebAPI data, edit the persisted SCG configuration inside the
container: replace `webapi_url`, `poem_url`, their tokens, and `metricprofiles`.
Keep the local Sensu URL and generated Sensu token. Add any real probes required
by those metric configurations to the image or mount them at their expected
paths, then run `scg-reload.py -t dev`. The sample fixtures and local probe do not
install the production ARGO probe collection.

The existing `scg-reload.py` command without `-t` reconciles all namespaces and
can delete namespaces absent from its configuration. For this single-tenant
sandbox, use `-t dev` as shown above.

## Persistence, credentials, and reset

Compose uses two named volumes:

- `backend-data`: Sensu's embedded database under `/var/lib/sensu`.
- `dev-state`: API key, SCG configuration, bootstrap markers, and agent cache.

Stop without removing data:

```sh
docker compose down
docker compose up -d --wait
```

Admin credentials initialize a new database. Changing `.env` does not change the
password in an existing database. Keep the original credentials for restarts,
or change the Sensu user password and environment consistently.

To delete this sandbox's persisted data and initialize it again:

```sh
docker compose down --volumes
docker compose up -d --wait
```

That reset removes the sandbox's checks, entities, events, credentials, and
persisted SCG configuration. Keep the two volumes together when moving or
restoring the environment.

## Build and run without Compose

From the repository root:

```sh
docker build -f docker/Dockerfile -t argo-scg-sensu-dev:rocky9 .
docker run -d --name argo-scg-dev --init \
  -p 127.0.0.1:3000:3000 -p 127.0.0.1:8080:8080 \
  -v argo-scg-backend:/var/lib/sensu \
  -v argo-scg-state:/var/lib/scg-dev \
  argo-scg-sensu-dev:rocky9
```

The image contains a snapshot of the source, tests, and fixtures. Compose adds
the live checkout mount for development. To use a live mount with `docker run`,
also pass `-v "$PWD:/workspace:ro"`.

## References

- [Sensu installation and initialization](https://docs.sensu.io/sensu-go/latest/operations/deploy-sensu/install-sensu/)
- [Sensu agent configuration](https://docs.sensu.io/sensu-go/latest/observability-pipeline/observe-schedule/agent/)
- [Sensu API keys](https://docs.sensu.io/sensu-go/latest/api/core/apikeys/)
