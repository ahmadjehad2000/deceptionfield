# AGPL-3.0 for MSSPs: a plain FAQ

Deceptionfield is licensed under the GNU Affero General Public License, version 3 (AGPL-3.0). This page explains what that means for an MSSP running it for clients. **It is not legal advice**: we are not your lawyers, and the licence text in `LICENSE` is what binds. Where the answer is genuinely unsettled we say so.

**Can I run Deceptionfield commercially, for paying clients?**
Yes. The AGPL does not restrict commercial use, charging for a service, or the number of clients.

**Do I have to publish anything if I run it unmodified?**
No. The AGPL's network clause (section 13) applies to a *modified* version. Running the released code as it is creates no duty to publish. (Distributing copies, for example handing a client a copy of the agent, is covered by the usual conveying terms: the agent is already released with its source, so pointing to this repository meets them.)

**What if I change the code?**
If you modify Deceptionfield and people interact with your modified version over a network, section 13 says you must offer those users the complete source of your modified version, under the AGPL, for free (a download link is the usual way). In practice: keep your changes in a public fork, or in a repository your users can reach, and link it from where they use the service.

**Who counts as "users interacting with it remotely"?**
- Your **staff and your clients' users** who sign in to the console: yes, clearly.
- **Intruders** who touch a decoy: unresolved. A decoy is the program interacting with someone over a network, so a cautious reading says yes; a narrower reading says a decoy pretending to be another service is not offering "the program" to a user. No court has ruled on this that we know of. If you run a modified decoy and want to be safe, keep the modified source public: that costs little and settles it.

**Do my own scripts, integrations and detections become AGPL?**
- Programs that talk to Deceptionfield over its REST API, MCP endpoint, webhooks, feeds or destinations are separate programs: they do not become AGPL by talking to it.
- Custom detections (YAML) and playbook packs are data the program reads, not code linked into it.
- The web app trap SDKs in `sdk/` are **AGPL-3.0-only too**. Linking one into a client's web application can make that application a combined work under the AGPL, which most clients will not accept. Until the SDKs have more permissive terms, use the web trap without the SDK where you can (the trap's routes and fields can be written by hand from [Web deception](web-deception.md)), or ask the maintainers first.

**Can I rebrand the console for my clients?**
Yes: the console's branding settings are there for that. The licence does not require you to show the Deceptionfield name to clients; it does require you not to remove the licence and copyright notices from the source, and, for a modified version, to offer the source as above.

**Can I offer it as a hosted product without my changes being public?**
Not with modifications kept private. If you need that, ask the maintainers about other terms; there is no commercial licence on offer today.

**What does the project promise me?**
Nothing beyond the licence: the software is provided without warranty (sections 15 and 16). See [SUPPORT.md](../SUPPORT.md) for what help exists.
