# Contributing

Thanks for helping. Open an issue before large changes so we can agree on direction. By contributing you agree your work is licensed under the [AGPL-3.0](LICENSE). Please follow the [code of conduct](CODE_OF_CONDUCT.md).

## Set up

You need Python 3.12 or newer, [uv](https://docs.astral.sh/uv/) and Docker.

```sh
uv sync
```

## Run the tests

The suite needs PostgreSQL. Start one in Docker:

```sh
docker run -d --name df-test-pg -p 5432:5432 -e POSTGRES_PASSWORD=postgres postgres:16
uv run pytest -q
```

The defaults match that container. To use another database set `DF_TEST_PG_HOST`, `DF_TEST_PG_PORT`, `DF_TEST_PG_USER`, `DF_TEST_PG_PASSWORD` and `DF_TEST_PG_NAME` (default `deceptionfield_test`). `tests/conftest.py` writes a throwaway manager config and configures Django itself, so do not set `DJANGO_SETTINGS_MODULE` and do not add one to the pytest settings. Remove the container when done: `docker rm -f df-test-pg`.

## Lint

```sh
uv run ruff check .
```

CI also runs `shellcheck -s sh install.sh` and `shellcheck scripts/public-snapshot.sh`.

## Console and agent

The console (`console/`, React and TypeScript) needs Node; the agent (`agent/`) needs the Go toolchain that `agent/go.mod` names. CI runs:

```sh
(cd console && npm ci && npm run typecheck && npm test && npm run build)
(cd agent && go vet ./... && go test ./...)
```

The console's browser journeys are `npm run e2e` after `npx playwright install chromium`; see [Console](docs/console.md).

## Installer end-to-end test

`tests/install/run.sh` runs `install.sh` against a real Docker Compose stack. Its first install is the one-line install: `install.sh` piped from a local web server, with the published image name tagged onto the image built here. It needs Linux, Docker with Compose v2, curl, python3 and free ports 19720, 19721 and 19729. It builds the image by default; set `DF_E2E_SKIP_BUILD=1` to reuse an existing `deceptionfield:e2e` image.

```sh
bash tests/install/run.sh
```

## Run a stack from a checkout

Build the image from your working tree, then let the installer start it with the Compose files in `deploy/`:

```sh
docker build -t deceptionfield:dev .
DF_IMAGE=deceptionfield DF_VERSION=dev DF_HOME=$HOME/df-dev ./install.sh
```

After a code change, rebuild and recreate the services:

```sh
docker build -t deceptionfield:dev .
docker compose --project-directory "$HOME/df-dev" up -d --force-recreate
```

The root `compose.yaml` is a thin override for the same purpose: it sets `build: .` and `image: deceptionfield:dev` on the services that use the application image, and is layered on `deploy/compose.yaml` against an existing install directory.

```sh
export DF_HOME=$HOME/df-dev
docker compose --project-directory . -f deploy/compose.yaml -f compose.yaml up -d --build
```

Set `COMPOSE_PROJECT_NAME` to keep a dev stack apart from a real install (the default is `deceptionfield`).

## Release a version

A version is one build. Never move or reuse a version tag: agents update only to a higher number, and nobody could tell two builds of one version apart (0.2.4 was published twice, and this is what it cost). A fix, however small, is a new number, or a hotfix of the last one: `0.2.6-hf`, then `0.2.6-hf.2` (`0.2.6.post1` and `.post2` in `pyproject.toml`). The agents of `0.2.6-hf` say `0.2.6-hotfix`: the installed ones know that word, and take only what they can read as later.

1. Raise the version in `pyproject.toml`, `install.sh` and `deploy/`, write the changelog, and push to `main`.
2. Sign the agents, on your own computer: `scripts/release-key.sh sums 0.2.8-hf`, then `scripts/release-key.sh sign KEY` ([keys/README.md](keys/README.md)). Commit the three files in `keys/` and push. A later change in `agent/` needs this again; the release refuses agents that are not the ones signed.
3. Tag that commit and push the tag: `git tag v0.2.8-hf && git push origin v0.2.8-hf`.
4. Wait until CI is green for the tag. If only a missing machine stopped a job, repeat that job.
5. On GitHub: **Actions**, **Release**, **Run workflow**, choose the tag under *Use workflow from*, and run it. It refuses a published version, a commit without green CI and one that is not on `main`. It publishes the release itself; do not publish one by hand. Its text is the changelog's section of that version. **Do not open a release on the Releases page yourself**: *Publish* there locks it at once, without a file, and that version is lost for good, even when the release is deleted. It happened to 0.2.6-hotfix, which is why there is a 0.2.6-hf.
6. If it fails, nothing is published: repeat it. If it failed after publishing, use **Re-run failed jobs**.

Two settings of the repository keep this true, set once: a ruleset for tags `v*` that restricts updates and deletions (**Settings, Rules, Rulesets**), and **Settings, Releases, Enable release immutability**.

## Pull requests

- Add or update tests with the change. Write the failing test first.
- Keep the change focused and the suite and lint green.
- Do not commit secrets, customer data or names of deployments.
- Update the docs in `docs/` when behavior changes. Describe only what is built.
