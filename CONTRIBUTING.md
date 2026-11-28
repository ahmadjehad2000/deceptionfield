# Contributing

Describe the operator task, expected behavior, and a reproducible test. Use synthetic records and isolated services. Remove credentials, organization identifiers and raw operational evidence before sharing a reproduction.

Use Python 3.12, PostgreSQL and the checked-in uv lock. Start in a fresh checkout. The command below installs the application in the project environment.

```sh
uv sync --locked
```

For a change to authorization, replay, containment or migrations, include both an allowed operation and the corresponding denial, retry or failure case. See the PostgreSQL test workflow under `.github/workflows/`. For protocol changes, exercise the real supported client. Include accessible names and a keyboard path when changing a user-facing control.

Contributions intentionally submitted for inclusion are provided under the project's Apache License 2.0. Retain notices for any third-party work you include. See [SECURITY.md](SECURITY.md) for private reporting.

