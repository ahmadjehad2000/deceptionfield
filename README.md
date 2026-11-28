# Deceptionfield

Deceptionfield is a self-hosted honeypot platform for security operations teams. Place a synthetic document on an internal share, then see which file was read, when it happened and which observation opened the case. The same investigation workflow supports web lures, isolated credentials and bounded SSH sessions. Analysts can follow the evidence in Deceptionfield or send it to Wazuh or Elastic Security.

**[Try it locally](#run-your-first-investigation)** · **[Take the illustrated tour](docs/START_HERE.md)** · **[Administrator wiki](https://github.com/ahmadjehad2000/deceptionfield/wiki)** · **[Explore integrations](docs/INTEGRATIONS.md)**

![Deceptionfield investigation console showing a synthetic SMB file read, its placement owner, and the linked source observation](docs/walkthrough/case.png)

The screenshot shows an installed 2.0.2 preview with a real Samba test capture replayed into a private database. A test client read the synthetic register. The analyst can see when and where the read occurred, follow the observation UUID and ask the placement owner whether the access was expected. [Walkthrough and browser evidence](docs/START_HERE.md)

## Run your first investigation

On a disposable Linux host with Git, Python 3, OpenSSL, Docker Engine and Docker Compose v2, start a fresh checkout. The first build needs access to the image and package registries.

```sh
git clone https://github.com/ahmadjehad2000/deceptionfield.git
cd deceptionfield
python3 qualification/compose-init.py
docker compose ps
```

1. Open **http://127.0.0.1:19720/** on the Docker host. Sign in as **operator** using the generated password in `.local/compose/operator.pass`.
2. From that host, make one request with `curl --fail http://127.0.0.1:19721/build-inventory`. This retrieves a synthetic inventory document from sensor **build**.
3. Open **Investigations → Cases** for site **north**. Select the restricted retrieval and follow its link under **Evidence**. Compare the source observation and manager ingestion times. The separate illustrated SMB example uses site **sandbox**.

Use `docker compose stop` to stop the lab and `docker compose start` to resume. The initializer creates private state and refuses to overwrite it. Both host ports bind to loopback. This demo uses the ordinary sensor. Private guarded HTTP, HTTPS, SSH and SMB each have a distinct setup and containment boundary. [Setup and commissioning](docs/wiki/Setup-and-commissioning.md)

## What you can operate

| Task | Where to start |
|---|---|
| Deploy document lures, isolated credentials, a bounded SSH session or a synthetic SMB share | [Profiles and trust boundaries](docs/wiki/Architecture-and-investigations.md) |
| Separate sites, give analysts access, enroll sensors and rotate their identities | [Sites, roles and fleet](docs/wiki/Sites-roles-and-fleet.md) |
| Deliver observations to Wazuh, Elastic or a signed webhook, or synchronize a case with Jira | [Connector setup and verification](docs/INTEGRATIONS.md) |
| Evaluate a SharePoint document, private Azure blob or disabled Entra account in a Microsoft sandbox | [Microsoft 365 and Azure setup and commissioning](docs/MICROSOFT.md) |
| Back up evidence, reconcile newer security decisions and rehearse an upgrade | [Backup, restore and upgrades](docs/wiki/Backup-restore-and-upgrades.md) |
| Withdraw exposure or diagnose an empty queue, expired policy or missing alert | [Emergency stop and troubleshooting](docs/wiki/Emergency-stop-and-troubleshooting.md) |

The [repository mirror of the wiki](docs/wiki/Home.md) travels with the source distribution.

## Release and contribution

**Current signed candidate** · [2.0.2-rc.3 downloads](https://github.com/ahmadjehad2000/deceptionfield/releases/tag/v2.0.2-rc.3) · [Production gate status and measured receiver performance](verification/2.0.2-rc.3/README.md).

Version **2.0.2** uses the Python package and command `deceptionfield`. The system uses Python 3.12, Django and PostgreSQL. Installation and integration results apply to their documented profiles. Live identity-provider, customer connector and disaster-recovery acceptance depend on the deployment. [Operations and release boundaries](docs/OPERATIONS.md) · [GitHub releases](https://github.com/ahmadjehad2000/deceptionfield/releases)

Use synthetic records when filing a reproducible issue. Report sensitive findings privately. [Contributing](CONTRIBUTING.md) · [Security policy](SECURITY.md) · [Apache 2.0 license](LICENSE) · [Third-party notices](NOTICE)
