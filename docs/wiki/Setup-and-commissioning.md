# Setup and commissioning

## Bring up a local demonstration

Use a disposable Linux host with Git, Python 3, OpenSSL, Docker Engine and Docker Compose v2. Run commands from the repository root as a user permitted to operate that Docker daemon. The first build downloads packages and images. Choose a host where ports 19720 and 19721 on loopback are available.

```sh
docker version
docker compose version
python3 qualification/compose-init.py
docker compose ps
```

The initializer builds the application, provisions PostgreSQL, migrates the schema and enrolls sensor **build** in site **north**. It generates separate database, console and sensor credentials under `.local/compose/`, configures a TLS collector and applies `examples/workspace.yaml`. Keep that directory private. On a failed partial setup, read the first failing command and inspect the existing state before deciding whether to resume or start in a fresh checkout.

| Service | What it does | How to check |
|---|---|---|
| postgres | Persists observations, cases and delivery work | `docker compose ps postgres` shows healthy |
| manager / ingress | Serves the console through the loopback proxy | Open **http://127.0.0.1:19720/** |
| sensor / collector | Handles the lure and authenticates telemetry to the manager | In **Fleet**, open **build** and compare desired and reported revision |
| worker | Processes deliveries | Inspect the destination record linked from an observation |

Sign in as **operator** using the generated password in `.local/compose/operator.pass`. From the Docker host, run `curl --fail http://127.0.0.1:19721/build-inventory`. Open **Investigations → Cases** for **north**. Follow the restricted retrieval to its source. If it is absent, check **Fleet** before trying repeatedly. A repeated GET is another observation.

## Commission a real placement

1. Agree on the site, owner, intended audience, permitted ingress and destination. Use synthetic content that can be recognized during cleanup.
2. As the site operator, open **Deception → Deployments**, select the sensor and choose **Validate and preview manifest**. Review the affected listener, placement and revision. Choose **Apply preview** after reviewing the diff. A concurrent change requires a new preview.
3. Compare the requested revision with the applied sensor report. For guarded services, verify the separate guard’s listening and healthy-containment receipts. An external SMB service requires its own client and supervisor checks.
4. For the restricted web path, choose **Commission a restricted placement**. Follow its retrieval instructions from the authorized network vantage point. Record UTC time, revision, source UUID, finding or commissioning trace, destination receipt and any independent rule alert.
5. Verify the expected negative case as well. For example, a simple HEAD preview and a restricted document GET produce different outcomes. Set an owner to repeat commissioning after a certificate, route or placement change.

## Run the manager outside Compose

Use Python 3.12 and a separate PostgreSQL database, database role, manager session key and protected directory. Install the verified distribution into a virtual environment or run `uv sync --locked` from the release checkout. Adapt the sample database config to the real database, password file and CA. Set the allowed `hosts` for the approved console name. Start in a fenced private environment.

```sh
deceptionfield --config manager.toml migrate
deceptionfield --config manager.toml check
deceptionfield --config manager.toml user first-operator north operator
deceptionfield --config manager.toml manager --bind 127.0.0.1 --port 18720
```

The user command prompts for a password. In a separate supervised service, run `deceptionfield --config manager.toml worker`. Keep configuration files and secrets outside the web root and decoy filesystems. Configure a verified TLS edge for remote console and sensor clients, and verified database TLS across network boundaries. Stop the Compose demo with `docker compose stop`; resume retained state with `docker compose start`.

[Manager configuration example](https://github.com/ahmadjehad2000/deceptionfield/blob/HEAD/examples/manager.toml) · [Compose initializer](https://github.com/ahmadjehad2000/deceptionfield/blob/HEAD/qualification/compose-init.py) · [Administrator wiki](https://github.com/ahmadjehad2000/deceptionfield/wiki/Home)
