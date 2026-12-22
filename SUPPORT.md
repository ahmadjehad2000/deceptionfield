# Support

Deceptionfield is maintained by one person, in the open. There is **no paid support, no service-level agreement and no commercial licence** today. Please plan for that if you run it for clients.

## Where to ask

| You have | Go to |
|---|---|
| A question about installing, configuring or using it | GitHub Discussions on this repository |
| A bug | A GitHub issue, with the version (**Settings, Health and backups** lists every service's), what you did, what you expected and what happened. **Settings, Health and backups, Download diagnostics** gives a bundle without secrets you can attach |
| A security vulnerability | Privately, as [SECURITY.md](SECURITY.md) says. Never in a public issue |
| A feature request | A GitHub issue labelled `enhancement`, with the problem it solves |

## What to expect

- Issues and discussions are read, usually within a week. Answers are best effort.
- Security reports get a first answer sooner than other issues, and fixes go out in a patch release.
- The latest 0.2.x release is the one supported; earlier releases are not patched. Upgrade first if you can.
- Release candidates (such as 0.2.4rc2 was) are for trying out. Run one in production only if you can roll back ([Backups](docs/backups.md)).

## Helping yourself

- The [docs](docs/) cover installation, every setting and every feature, and each page says what was and was not tested.
- [High availability and recovery](docs/high-availability.md), [Threat model](docs/threat-model.md) and [AGPL-3.0 for MSSPs](docs/agpl-for-mssps.md) answer the questions an MSSP asks before relying on it.
