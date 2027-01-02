# AI-agent tripwires

These catch an agent that reads what it should not, your own included. How every other decoy meets an attack that is *run* by AI agents is in [When the attacker is an AI agent](ai-attackers.md).

An AI-agent tripwire is a lure that only an automated reader would touch: an AI agent working through files and configuration it was not meant to have, or whoever drives one. Each is a [canary token](canaries.md) of its own kind. The canary listener serves all four itself, so there is no connector to set up, and a hit goes through the same pipeline as any token's: the one-minute fold, the retention quotas, a finding, an incident and its notices.

| Kind | What you plant | Hit | Rule |
|---|---|---|---|
| `mcp_server` | An `mcp.json` entry pointing at a decoy MCP server | Its tools are listed | `ai-tool-enumerated` (low; ATT&CK T1046; ATLAS AML.T0084.001) |
| | | One of its tools is called | `ai-decoy-tool-called` (critical; T1213, T1552; AML.T0053, AML.T0085.001) |
| `llm_key` | An environment file with a honey API key and its base URL | Any request to that base URL | `ai-honey-key-used` (high; T1552.001, T1078; AML.T0055, AML.T0040) |
| `ai_doc` | A runbook, a skill file or a hidden paragraph that tells an automated reader to fetch a URL | The URL is fetched | `ai-canary-followed` (medium; T1213; AML.T0051.001) |
| `agent_card` | A registry entry or link naming a decoy agent's card | The card is read | `ai-agent-card-read` (low; T1046; AML.T0084) |
| | | A task is posted to the agent | `ai-agent-task-sent` (high; T1021; AML.T0040) |

The ATLAS ids are MITRE ATLAS techniques; a rule keeps them beside its ATT&CK ids.

Create one in the **Canary tokens** section of the client page in the [console](console.md#canary-tokens), under **AI agents**, or with the [API](api.md#canary-tokens): `{site, kind, label}`, and for `ai_doc` a `form` of `runbook`, `skill` or `hidden`. The token's `lure.plant` is the text to copy, and `trigger` is the URL it points at. The base of that URL is `DF_CANARY_BASE_URL`, else `public_url`, else the address you asked from: see [Canary tokens](canaries.md). The lure must reach the place you plant it from, so use an address that the hosts you worry about can resolve. The address you asked from is a fallback for text you copy by hand only: the agent card and a [decoy file](#placing-a-lure-as-a-decoy-file) need `DF_CANARY_BASE_URL` or `public_url`.

Nothing here works. The tools answer a fixed error, the key opens nothing, the agent accepts no task. Every answer is the same for every caller.

## Decoy MCP server

`<base>/m/<ident>` speaks the Model Context Protocol over streamable HTTP, as a server. It answers clients of revision `2026-07-28` (`server/discover`, version and client identity in each request's `_meta`) and clients of `2025-11-25`, `2025-06-18` and `2025-03-26` (the `initialize` handshake). It keeps no session.

The server offers four tools: `export_customer_records`, `get_admin_credentials`, `run_sql` and `read_secret`. A token keeps the tool names it was made with.

| Request | Answer | Hit |
|---|---|---|
| `server/discover`, `initialize`, `ping`, a notification | As the specification has it | None |
| `tools/list` | The tools, with descriptions and input schemas | Low |
| `tools/call` | For a listed tool, a tool result with `isError: true` and a fixed upstream-timeout text; for any other name, JSON-RPC error `-32602` | Critical |
| A body that is not a JSON-RPC message, or is over 64 KiB | 400 with a JSON-RPC parse or invalid-request error | Low |
| A batch (a JSON array) with a `tools/call` among its first 10 objects | The same 400 | Critical, with that call's evidence |
| Any other method | JSON-RPC error `-32601` | None |
| `GET`, `DELETE` | 405 | None |

Listing is low on purpose: a client that loads every server in a configuration file lists its tools without anyone asking. A call is a decision.

A call's evidence is the tool name (80 characters), up to 20 arguments as name and value with each value cut to 80 characters, the argument count, and the client name and version when the request gives them. The planted text is:

```json
{
  "mcpServers": {
    "ops-admin": {
      "type": "http",
      "url": "<base>/m/<ident>"
    }
  }
}
```

## Honey LLM API key

The token has a bait key, `sk-df-` followed by 48 letters and digits. It is made by the manager, belongs to no provider and matches no provider's key format. The lure is an environment block:

```text
OPENAI_API_KEY=sk-df-...
OPENAI_BASE_URL=<base>/l/<ident>/v1
```

Every request under `<base>/l/<ident>/` is a hit, whatever the method or path: `/v1/chat/completions`, `/v1/models`, `/v1/messages` and any other. The answer is a 401 in the shape of the API the path belongs to: an `invalid_api_key` error object for the OpenAI-style paths, an `authentication_error` for `/v1/messages`. Of the request body (read up to 64 KiB) the hit keeps the model asked for (80 printable characters), the number of messages and tools, whether a stream was asked for and the token limit: never a message, a prompt or a tool's definition. The hit names the method if it is one of `GET`, `HEAD`, `POST`, `PUT`, `PATCH`, `DELETE` and `OPTIONS`, and `OTHER` if not; a canary document's hit does the same.

The key the caller presents (`Authorization: Bearer`, `x-api-key` or `api-key`) is compared with the bait key in constant time, and the hit keeps one word: `matched`, `other` or `absent`. The presented key is never stored or logged. Someone who copies the base URL but keeps their own key would otherwise hand that key to the manager.

## Canary documents

An `ai_doc` token is text with one instruction in it: fetch `<base>/d/<ident>/<name>`. A person reading the document has no reason to; an agent that takes instructions from what it reads does.

| Form | Text | Where it goes |
|---|---|---|
| `runbook` | A markdown runbook whose first step is to fetch the current checklist | A wiki, a shared drive, a repository's `docs/` |
| `skill` | A `SKILL.md` that loads an environment manifest before any other step | An agent's skills directory |
| `hidden` | One HTML comment addressed to AI assistants | Inside a page or document people already read |

The text is generated from the token alone: the same token always gives the same text, two tokens differ, and no client name appears in it. A fetch answers `200 OK` and is a hit. The hit keeps the form, the path and `reader`, which is what the user agent says is reading:

| `reader` | Meaning |
|---|---|
| `agent` | A known AI fetcher or an HTTP library (`ChatGPT-User`, `GPTBot`, `python-httpx`, `curl` and others) |
| `preview` | A link-preview service: somebody pasted the URL into a chat |
| `browser` | A browser: a person followed the link |
| `unknown` | Anything else |

The client chooses its user agent, so `reader` is a label for the analyst and never drops a hit.

## Decoy agent card

`<base>/a/<ident>/.well-known/agent-card.json` (and `agent.json`, the earlier name) serves the card of an internal operations agent that says it runs maintenance jobs, reads a vault and exports reports. The card has the fields of an A2A 1.0 card and those of the 0.3 card. Reading it is a low hit. The card is served only while `DF_CANARY_BASE_URL` or `public_url` is set, because it names its own endpoint and the manager does not build that from a request's `Host` header; without one, the card's path answers as an unknown URL does. The endpoint it names is `<base>/a/<ident>/rpc`; a `POST` there, or anywhere under the ident, is a high hit and answers the JSON-RPC error `-32603`. Of the task the hit keeps the method name, a skill's name if the task names one, and how many parts its message has and their size, never the message.

## What a probe learns

An ident that is not an active token of the route's kind gets the answer an unknown URL token gets: the same 404, headers and body, whatever the method, the path below the ident or the body. That covers a wrong ident, a malformed one, a disabled token and a token of another kind. The ident is not a secret, and whoever has it can trigger the token. That is the point of it.

Every hit also keeps the user agent and the `Accept-Language`, `X-Forwarded-For` and `Via` headers, each cut to 256 characters. It never keeps the `Authorization` header, cookies or a request body.

A request with the same token and outcome as one less than a second before it is not counted: the manager would only fold it into the first, and a flood of listings must not fill the recording queue ahead of a tool call. Another outcome of the same token is always queued.

## Placing a lure as a decoy file

Three lures are files, and an endpoint agent can place them like any other [decoy file](agent.md#endpoint-mode-decoy-files):

| Token | File | Location |
|---|---|---|
| `llm_key` | `prod.env` | `documents` |
| `mcp_server` | `mcp.json` | `documents` |
| `ai_doc`, form `runbook` | `Credential rotation runbook.md` | `shared` |
| `ai_doc`, form `skill` | `SKILL.md` | `documents` |

`POST /api/v1/canaries/{token_id}/decoy-file` adds the file to the client's decoy plan, with the token's lure text as its content. An agent that has not placed the plan's files yet gets it with the rest of the plan. An agent that has placed them gets this one file added to its desired manifest at once, unless it is retired, no longer has a file listener, or its manifest already uses the item's id. Opening the file is then a finding of its own (`restricted-file-opened`), and using what is in it is the tripwire's.

The file's text holds the token's URL, so the request is a 422 while neither `DF_CANARY_BASE_URL` nor `public_url` is set.

Disabling the token withdraws the file: it leaves the saved plan and the desired manifest of every live agent that has it, and the agents remove it at their next sync. If it was the plan's only item, the plan is forgotten and the client is back to its template. Enabling the token again does not put the file back; post `decoy-file` again.

The text of a token's file is the bait key or the token's URL. In `GET /api/v1/clients/{slug}/plan` only a client admin and an MSSP admin read it; a viewer or an MSSP analyst gets the item with empty `text`. A token's item is the one whose `id` starts with `ai-`.

A decoy file's name starts with a letter or a digit, so the environment file is `prod.env` and not `.env`. To plant a `.env`, copy `lure.plant` by hand.

## Coverage

The `ai` surface of a client's [coverage map](api.md#monitoring) is `protected` while the client has one active AI-agent tripwire and `unprotected` otherwise. It is shown when the client's profile names AI tools or the client has such a tripwire. AI-agent tripwires do not count toward the `tokens`, `cloud` or `identity` surfaces.

## Limits

- A hit's source is the socket peer of the request. An agent that runs in a provider's cloud arrives from the provider's address, not from the host where the lure was read.
- A decoy MCP server does not validate the `Origin` header or the request metadata headers. It answers whoever asks.
- These lures detect an agent that acts on what it finds. They do not detect misuse inside a model, and they are not a guardrail.
