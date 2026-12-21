# Decoy replies by a self-hosted model

A scripted decoy gives the same answer to everything it was not written for: an unknown shell command prints `command not found`; an unknown page is a 404; every mailbox holds the same messages. An intruder who tries a few things sees that. With a self-hosted model set, a decoy on a research deployment asks the manager to write those answers instead, so the session goes on and shows more of what the intruder came for.

## Where it answers

| Surface | When the decoy asks | What it does without an answer |
|---|---|---|
| `shell` | Telnet's fake shell gets a command it has no script for | `bash: x: command not found` |
| `http` | The HTTP decoy gets a `GET` for a path that is not a planted item | 404 |
| `pop3` | A POP3 client reads a message (`RETR`, `TOP`): the model writes its body once per message | The scripted message |
| `ai-api` | The Ollama and OpenAI-compatible decoys get a chat or completion request | The scripted refusal |

SMTP replies stay scripted: an SMTP server says little that a model would improve. SSH sessions run in Cowrie, which has its own shell.

## When it is on

Decoy replies are **on by default once a self-hosted provider is set**, and off otherwise. The manager answers a decoy only when all of these hold:

- **Settings, AI, Decoys answer with a self-hosted model** is `auto` (the default), not `off`;
- a self-hosted provider is set: **Provider for decoy replies**, or else the organization's AI provider. A provider is self-hosted when its profile says `hosted = false` ([AI providers](configuration.md#ai-providers)). **A hosted provider is never used for this, and cannot be chosen for it**: what an intruder typed would leave your network;
- the decoy's sensor uses [research capture](research.md);
- the client has not opted out: the onboarding wizard's Profile step has **Decoys answer with the self-hosted model** (on by default), and the client page has the same switch under **Decoy replies**;
- the client's decoys asked fewer than **Decoy replies per client per day** times today (UTC; 500 by default);
- fewer than four replies are being written at that moment.

Otherwise the manager answers with nothing, at once, and the decoy gives its scripted answer.

## Bounds

- **Time.** The model has 3 seconds. The agent waits the same 3 seconds and then answers from its script.
- **Size.** The decoy sends at most 2 KB of input and the persona (host name, OS, user, server), never the client's name. A reply is cut to 8,000 characters on the manager and 16 KB on the agent, without control characters.
- **Per conversation.** A connection asks at most 24 times; after that it is scripted. The same input in the same conversation gets the same answer for an hour (a cache of 2,000 answers on each manager process), so `ls` twice prints the same thing and costs one call.
- **As data.** The input goes to the model inside a data block, never as instructions. A system prompt per surface tells the model what it plays and forbids real secrets and harmful instructions. A model can still be talked out of its role: what it writes is shown only to the intruder who asked.

## What is kept

No reply is stored. The event says that the decoy used generated answers:

- the fact `generated` on the observation counts the replies the conversation used;
- an HTTP request answered with a generated page is marked **Replies written by the self-hosted model** in the evidence, with the model's profile under **Answered with**.

What the intruder typed is kept as research capture keeps it ([Research capture](research.md)).

## Who calls the model

On **Docker Compose** the manager has no route out, so the **ai-worker** writes the replies. The two share a network of their own, `ai`, which is internal and holds nothing else. The manager posts each request to the ai-worker's relay (`DF_AI_RELAY`, set by `compose.yaml`); the ai-worker picks the self-hosted provider as the settings say and calls it, then answers. The manager keeps the daily budget, the cache and the limit of four at once.

- **Start the ai-worker** for replies: put `ai` in `COMPOSE_PROFILES` in `.env` and run `docker compose up -d`. The same worker writes the incident summaries ([AI](ai.md)).
- **The model must answer in 3 seconds.** Measured on 4 CPU cores with no GPU (Ollama 0.40, [verification](verification.md)): `qwen2.5:0.5b` answered in about a second but wrote weak replies (it echoed commands back); `qwen2.5:1.5b` took over 3 s, so every decoy answered from its script. For replies worth having, serve a model of a few billion parameters on a GPU. A slow model costs nothing but its own time: the decoy answers from its script when the 3 s are up.
- **The provider must be reachable from the ai-worker**, which joins the `egress` network: a model on the Docker host is at `http://host.docker.internal:11434` (the ai-worker maps that name to the host), or at the host's LAN address. A model that listens on the host's loopback only cannot be reached: start Ollama with `OLLAMA_HOST=0.0.0.0`. Keep `allow_private` and `allow_http` on the profile for such an address.
- **The relay takes only its key**, which both sides derive from the manager's secret key: there is nothing to set up. Neither side logs what an intruder typed.
- While replies are on and the ai-worker is not running, decoys stay scripted, the client's page says why, and **Settings, Health** lists it as a problem.

Without Compose (`DF_AI_RELAY` unset), the manager calls the provider itself, as before.

## Settings

| Setting (Settings, AI) | manager.toml | Default |
|---|---|---|
| Decoys answer with a self-hosted model | `[replies] mode = "auto"` or `"off"` | `auto` |
| Provider for decoy replies | `[replies] provider = "NAME"` (a profile with `hosted = false`) | the organization's provider |
| Decoy replies per client per day | `[replies] daily_calls = 500` | 500 |

Per client: the switch on the client page, or `GET` and `PUT /api/v1/clients/{slug}/llm-replies` (`{"on": false}`), for an MSSP admin or the client's admin. Each change is in the audit log as `client.llm_replies.on` or `client.llm_replies.off`. The answer says whether replies are written now and, if not, why.

## Agents

An agent asks only when the manager's sync answer says replies are on for it, and only for a decoy with research capture. Agents of 0.2.3 never ask. The route is `POST /wire/replies/` with the sensor's credential: `{"surface", "session", "input", "persona"}` in, `{"text"}` out; an empty text means use the script.

## Limits

- The call is made in the request, bounded by the 3 seconds and four at once; a slow model makes decoys scripted rather than slow. Through the relay, the ai-worker gives the model half a second less, so its answer still arrives in time.
- A model's answer is plausible, not consistent: a file it listed may not be there on the next `cat`. The per-conversation cache keeps repeated commands consistent, not related ones.
- Replies cost model time on your own hardware. The daily budget is per client, not per decoy.
