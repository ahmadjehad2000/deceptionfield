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

- The call is made in the request, bounded by the 3 seconds and four at once; a slow model makes decoys scripted rather than slow.
- A model's answer is plausible, not consistent: a file it listed may not be there on the next `cat`. The per-conversation cache keeps repeated commands consistent, not related ones.
- Replies cost model time on your own hardware. The daily budget is per client, not per decoy.
