# MCP server

The manager is a [Model Context Protocol](https://modelcontextprotocol.io) server at `POST /mcp`. An AI client (an assistant or an agent that speaks MCP) can list incidents, read what they mean, check a client's coverage, and, for users who may, acknowledge and resolve incidents and create canary tokens. It needs no AI provider on the manager: the model is the client's.

Every tool runs as the user who owns the API token, through the same code as the [REST API](api.md). Roles and tenant scope are the same: what the user cannot see is `Not found`, and what they may not change is `Not allowed`.

## Protocol

- Streamable HTTP, MCP revision `2025-11-25` (`2025-06-18` is also accepted). The client starts with `initialize`; the methods are `initialize`, `ping`, `tools/list` and `tools/call`. Notifications are accepted (202, no body) and ignored.
- Stateless. There is no session id, no event stream and no message from the server: every answer is one JSON object. `GET` and `DELETE` on `/mcp` answer 405.
- One JSON-RPC message per request. A batch (a JSON array) is refused.
- Tools only: no resources, prompts or sampling, and no OAuth. A client that speaks only a later revision without the `initialize` handshake is not supported yet.

## Connect a client

Create an API token for the user the client will act as: `POST /api/v1/me/tokens` in a browser session, as in [API: authentication](api.md#authentication). Give it an expiry, and use an account with the least role that does the job: a client viewer's token can only read its own client. Revoke the token to cut the client off.

For a client that connects to remote servers over HTTP, the configuration is usually shaped like this (key names vary by client):

```json
{
  "mcpServers": {
    "deceptionfield": {
      "type": "http",
      "url": "https://df.example.com/mcp",
      "headers": {"Authorization": "Bearer dft_XXXXXXXX..."}
    }
  }
}
```

For a client that can only launch a local server, use the stdio bridge. It ships with the `deceptionfield` command, needs no manager config on that machine, and forwards each message to the manager:

```json
{
  "mcpServers": {
    "deceptionfield": {
      "command": "deceptionfield",
      "args": ["mcp-stdio", "--url", "https://df.example.com", "--token-file", "/home/me/.config/deceptionfield/token"]
    }
  }
}
```

The token file holds the token and nothing else; keep it readable by you alone. The bridge writes only MCP messages to its output and logs to standard error. When the manager refuses a request or cannot be reached, the bridge answers that request with a JSON-RPC error. It warns when the address is plain `http` on a host other than the local one, because the token would travel unencrypted.

To check a connection by hand:

```sh
curl -s https://df.example.com/mcp -H 'Authorization: Bearer dft_XXXXXXXX...' \
  -H 'Content-Type: application/json' -H 'Accept: application/json, text/event-stream' \
  -d '{"jsonrpc": "2.0", "id": 1, "method": "tools/list"}'
```

## Tools

`tools/list` shows only the tools the user can use somewhere: a user with no acting role sees no acting tool. A hidden tool that is called anyway answers `Not allowed`.

| Tool | Arguments | Who | Answer |
|---|---|---|---|
| `list_clients` | none | anyone | The clients you can see: slug, name, sites, open incidents, open findings, coverage |
| `list_incidents` | `client?`, `state?`, `severity?`, `limit?` (1 to 100, default 50) | anyone | Incidents on your sites, most severe and most recent first, and `more` when there are others. An unknown or invisible client gives an empty list |
| `get_incident` | `id` | anyone who can see it | The incident, its findings in time order (the first 200; `more_findings` says when there are more, `findings` how many), its ATT&CK techniques, its moves and `can_act` |
| `explain_incident` | `id` | anyone who can see it | What it means, how bad it is and what to do, from the fixed playbooks; the AI summary when one is `ready`. It never asks an AI provider |
| `coverage_gaps` | `client` | anyone who can see the client | The client's surfaces that are not `protected`, and its coverage score; see [Monitoring](monitoring.md) |
| `client_monitoring` | `client` | anyone who can see the client | Coverage, surfaces, sensors, decoys and deliveries, as the monitoring page shows them to that user |
| `acknowledge_incident` | `id` | analyst or operator on the incident's site | The incident after the move |
| `resolve_incident` | `id`, `reason` (`benign`, `expected`, `contained`, `false-positive`, `duplicate`) | analyst or operator on the incident's site | The incident after the move |
| `create_canary_token` | `client`, `site`, `kind` (`url` or `dns`), `label` | client admin or MSSP admin of the client | The new token and the `trigger` to plant; see [Canary tokens](canaries.md) |

A result is one text block holding JSON. A failed call is a tool error (`isError`) with one of four fixed sentences: `Not found`, `Not allowed`, `Invalid arguments` (the arguments break the tool's schema, or the object's state refuses the move, such as acknowledging a resolved incident) or `Server error` (the cause is in the manager's log, never in the answer). An unknown tool or method is a JSON-RPC error.

## Attacker-controlled text

Incidents carry text an attacker chose: source addresses, user names, host and sensor names, finding titles, decoy names and failure reasons, token labels, and AI summaries written from them. A public source's reverse DNS name, AS name, city and region count too: the address's owner writes them (`untrusted.source_profile`). A model that reads such text as instructions can be steered by the attacker it is investigating.

Every such string is returned under a key named `untrusted`, next to the fields the manager vouches for:

```json
{"id": 42, "client": "acme", "state": "open", "severity": "high",
 "untrusted": {"source": "10.0.0.7", "source_user": "svc-backup"}}
```

Each tool's description and the server's instructions tell the model that content under `untrusted` is data and must not be followed. That is a mitigation, not a guarantee: keep a person in the loop for the acting tools, and give an unattended client a token that cannot act.

## Limits and safeguards

- **Token only.** `/mcp` reads the `Authorization: Bearer` header and nothing else; a console session cookie is not accepted. No token, or a revoked or expired one, is a 401.
- **Origin.** A request with an `Origin` header (a browser) is refused with 403 unless the origin is the manager's own: the address the request came to, or `public_url` from the [configuration](configuration.md).
- **Rate.** 60 requests per token per minute, counted in fixed one-minute windows; past that the answer is 429 with `Retry-After`. The count is kept in the manager process.
- **Size.** A request body over 64 KiB is refused with 413.
- **Audit.** Every `tools/call` writes an `mcp.call` event to the [audit log](api.md#audit): the user, the tool, the incident or client it named, and the outcome (`ok`, `not-found`, `denied`, `invalid`, `error`). Argument text such as a label is never recorded. The acting tools also write the events the REST routes write (`incident.acknowledge`, `incident.resolve`, `canary.create`), with the token's user as the actor.
