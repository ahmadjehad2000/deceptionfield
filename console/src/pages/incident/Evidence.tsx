import { Link } from "react-router-dom";
import { techniqueLabel } from "./Workflow";
import { useState, type ReactNode } from "react";
import { api, ApiError, reason } from "../../api/client";
import type { CanaryForm, EvidenceToken, FindingEvidence, LogProvider } from "../../api/types";
import { zonedTime } from "../../time";
import { useLoad } from "../../useLoad";
import { FORM, KIND } from "../client/canaryKinds";
import { CapturePanel } from "./Capture";
import { SessionReplay } from "./Replay";

/** "T1021.002" links to attack.mitre.org/techniques/T1021/002/. */
export const attackUrl = (id: string) => `https://attack.mitre.org/techniques/${id.replace(".", "/")}/`;
const atlasUrl = (id: string) => `https://atlas.mitre.org/techniques/${id}`;

// A retrieved payload's type, from its first bytes (fetcher.kind).
const FILE_KIND: Record<string, string> = { elf: "Linux executable (ELF)", pe: "Windows executable (PE)", "mach-o": "macOS executable (Mach-O)", script: "Script", archive: "Archive", html: "Web page", text: "Text", data: "Data" };

// What the sensors and tokens report, in words. A value this console does not know is shown as sent.
const OUTCOME: Record<string, string> = {
  served: "Served", "headers sent": "Headers sent", expired: "Declined: the placement had expired", missing: "Nothing at that path",
  interrupted: "Interrupted", accepted: "Connection accepted", written: "Banner sent", inactive: "Declined: the placement is not active",
  elsewhere: "The planted password was tried on a decoy at another client",
  opened: "The file was opened", drifted: "The file was changed", triggered: "The token was triggered", "key-used": "The honey credential was used",
  "signed-in": "A sign-in was attempted", "ticket-requested": "A Kerberos service ticket was requested", "tools-listed": "The tools were listed",
  "tool-called": "A tool was called", "llm-key-used": "A request reached the honey key's endpoint", "canary-followed": "The planted instruction was followed",
  "card-read": "The agent card was read", "task-sent": "A task was sent to the decoy agent", retrieved: "The fetch worker retrieved the file",
  refused: "Refused: a decoy answers GET and HEAD only", seen: "Something asked the LAN where the decoy host is",
  answered: "A host answered for a name that does not exist", "route-hit": "A decoy route of the web application was requested",
  "cookie-tampered": "The honey cookie came back changed", "field-filled": "The hidden honey field was filled in",
};
const SIGN_IN: Record<string, string> = {
  basic: "HTTP Basic authentication", form: "A posted sign-in form", json: "A posted JSON body", ntlm: "Windows (NTLM)",
  "ldap-simple": "An LDAP simple bind", sasl: "An LDAP SASL bind (NTLM)", mysql: "A MySQL sign-in", mssql: "A SQL Server login",
  ftp: "FTP USER and PASS", telnet: "A Telnet login", redis: "Redis AUTH", vnc: "VNC authentication",
  "snmp-community": "An SNMP community string", "rdp-cookie": "The user name in a Remote Desktop request",
  bearer: "A bearer token", ssh: "An SSH login", postgres: "A PostgreSQL password", mongodb: "A MongoDB SCRAM sign-in",
  mqtt: "An MQTT CONNECT", smtp: "SMTP AUTH", pop3: "POP3 USER and PASS", sip: "A SIP digest sign-in",
  adb: "An Android debug key",
};
const EXPLOIT: Record<string, string> = {
  "redis-file-write": "Writing a file through Redis (CONFIG SET dir / dbfilename)", "redis-rogue-master": "Pointing Redis at a rogue master",
  "redis-module-load": "Loading a Redis module", "redis-lua": "Running Lua on Redis", "mysql-file-access": "Reading or writing files through SQL",
  "ftp-site-command": "An FTP SITE command",
  "elasticsearch-script-exec": "Running a script on Elasticsearch", "elasticsearch-wipe": "Deleting Elasticsearch indices",
  "elasticsearch-data-dump": "Dumping Elasticsearch data", "docker-container-create": "Starting a container on the Docker API",
  "docker-host-escape": "A container with the host's file system or privileges", "ai-model-tampering": "Pulling, creating or deleting a model",
  "comfyui-node-install": "Installing a ComfyUI custom node", "router-command-injection": "A shell command in a router's management call",
  "postgres-command-exec": "Running a program through PostgreSQL", "postgres-file-access": "Reading or writing files through PostgreSQL",
  "mongodb-data-dump": "Dumping MongoDB data", "mongodb-ransom": "Dropping MongoDB data or leaving a ransom note",
  "memcached-flush": "Flushing Memcached", "sip-toll-fraud": "A call to an outside number through the PBX",
  "adb-shell-exec": "Downloading and running a program through Android debugging", "dicom-data-query": "Querying or retrieving studies from the archive",
  "smtp-open-relay": "Relaying mail to an outside address",
};
const SCHEME: Record<string, string> = {
  ntlmv1: "NTLMv1", ntlmv2: "NTLMv2", "mysql-native": "MySQL native password", "mysql-sha2": "MySQL caching SHA-2", vnc: "VNC DES",
};
const CLASS: Record<string, string> = { U: "upper case", l: "lower case", d: "digits", s: "symbols" };
const AUTHORIZATION: Record<string, string> = {
  basic: "Basic. Its value is not kept", bearer: "Bearer token. The token is not kept", other: "Another scheme. Its value is not kept",
};
const count = (n: number, unit: string) => `${n.toLocaleString("en-US")} ${unit}${n === 1 ? "" : "s"}`;
/** How long a connection lasted, in the unit a person would say. */
export const lasted = (ms: number) => (ms < 1000 ? `${ms} ms` : `${(ms / 1000).toFixed(ms < 10000 ? 1 : 0)} s`);
const FILE_ACTION: Record<string, string> = { read: "Read", modify: "Modified", rename: "Renamed", delete: "Deleted" };
const PROTOCOL: Record<string, string> = {
  http: "HTTP", https: "HTTPS", tcp: "TCP", ssh: "SSH", file: "File", smb: "SMB", rdp: "Remote Desktop", ldap: "LDAP",
  mssql: "SQL Server", mysql: "MySQL", redis: "Redis", telnet: "Telnet", ftp: "FTP", snmp: "SNMP", vnc: "VNC", git: "Git",
  "kube-api": "Kubernetes API", "decoy-host": "Decoy host", "poison-watch": "Name poisoning watch",
  elasticsearch: "Elasticsearch", postgres: "PostgreSQL", mongodb: "MongoDB", "docker-api": "Docker Engine API", mqtt: "MQTT",
  memcached: "Memcached", sip: "SIP", ipp: "Printer (IPP)", dicom: "DICOM", hl7: "HL7", adb: "Android debugging", tr069: "TR-069",
  smtp: "SMTP", pop3: "POP3", ollama: "Ollama", "openai-api": "OpenAI-compatible API", comfyui: "ComfyUI",
};
// The facts a decoy host or the poison watch reports, in words.
const HOST_FACT: Record<string, string> = {
  via: "Seen as", mac: "Hardware address that asked", protocol: "Name protocol", name: "Bait name asked for",
  answer: "Address the poisoner gave",
};
const HOST_VALUE: Record<string, string> = {
  arp: "An ARP request for the decoy address: a sweep of the LAN looks for every address this way",
  llmnr: "LLMNR", nbns: "NetBIOS name service", mdns: "mDNS",
};
const LOCATION: Record<string, string> = { documents: "Documents folder", shared: "Shared folder" };
const AUDIENCE: Record<string, string> = { restricted: "Restricted", public: "Public" };
const TOPOLOGY: Record<string, string> = {
  direct: "the client connects directly", intermediary: "an intermediary, not the client", unknown: "may be a proxy or a gateway",
  "cloud-log": "as the provider's log names it", "identity-log": "as the directory's log names it",
};
const PROVIDER: Record<LogProvider, string> = { aws: "AWS CloudTrail", azure: "Microsoft Entra sign-in log", gcp: "Google Cloud audit log", entra: "Microsoft Entra sign-in log", ad: "Active Directory security log" };
const KEY: Record<string, string> = {
  matched: "The bait key itself was presented", other: "Another key was presented. It was not kept", absent: "No key was presented",
};
const API_FAMILY: Record<string, string> = { messages: "Messages API", openai: "Chat completions API" };
const READER: Record<string, string> = { agent: "An AI agent or a script", browser: "A browser", preview: "A link-preview service", unknown: "Unknown" };
const words = (table: Record<string, string>, id: string) => table[id] ?? id;

/** A token in a few words: its kind, and its label when the reader may know it. */
export function tokenName(t: Pick<EvidenceToken, "kind" | "label">): string {
  return t.label ? `${KIND[t.kind]}, "${t.label}"` : KIND[t.kind];
}

export interface Fact {
  term: string;
  text: string;
  /** Shown in the data face: an address, a path, an id. */
  mono?: boolean;
  /** A few plain words after the value: what an address is. */
  note?: string;
}

/** The evidence as rows of plain facts, in reading order. A fact nothing is known about is left out. */
export function factsOf(e: FindingEvidence): Fact[] {
  const rows: Fact[] = [];
  const add = (term: string, text: string | null | undefined, mono = false) => {
    if (text) rows.push({ term, text, mono });
  };
  const { decoy, actor, token, request, connection, credential, session, payload, lookup, log, agent } = e;

  add("Observed", zonedTime(e.observed));
  // More than an hour late (states.LATE): the agent was cut off, or says when it was and nobody can check.
  if (Date.parse(e.received) - Date.parse(e.observed) > 3_600_000) add("Arrived late", `${zonedTime(e.received)}. The time above is what the agent said`);
  if (token) {
    add("Token", KIND[token.kind]);
    add("Planted at", token.label);
    add(e.family === "identity" ? "Honey account" : "Honey credential", token.identifier, true);
  }
  if (decoy && e.family === "endpoint") {
    add("Decoy file", decoy.file_name ?? decoy.title ?? decoy.placement, Boolean(decoy.file_name));
    add("Placed in", decoy.file_location && words(LOCATION, decoy.file_location));
    add("Operation", words(FILE_ACTION, e.action));
    add("Result", words(OUTCOME, e.outcome));
    if (actor) {
      // Seen, but gone before it could be looked at: say so, or "Unknown" twice reads like a fault.
      const gone = !actor.user && !actor.process && actor.pid !== null;
      if (gone) add("Local user", "Unknown: the program ended before it could be named");
      else add("Local user", actor.user ?? "Unknown", true);
      const again = /^\+(\d+) more$/.exec(actor.process ?? "");
      if (again) add("Opened again", `${count(Number(again[1]), "more time")} within a minute or so of the last alert for this file${actor.user === null ? ". The agent could not tell by whom" : ", by the same user"}`);
      else add("Process", `${actor.process ?? "Unknown"}${actor.pid !== null ? ` (process id ${actor.pid})` : ""}`, true);
    }
    add("On the host of sensor", e.sensor, true);
  } else if (decoy) {
    add("Decoy", decoy.title ?? decoy.placement);
    add("Service", decoy.protocol ? `${words(PROTOCOL, decoy.protocol)}${decoy.port !== null ? ` on port ${decoy.port}` : ""}` : decoy.listener);
    const path = request?.path ?? decoy.path;
    // A TCP decoy has no request: the connection is described below.
    if (!connection) add("Request", path ? `${e.action} ${path}` : e.action, true);
    add("Result", words(OUTCOME, e.outcome));
    if (credential) {
      add("User name tried", credential.username ?? "None was sent", Boolean(credential.username));
      add("Domain", credential.domain, true);
      add("Workstation", credential.workstation, true);
      add("Client named itself", credential.client_name);
      add("Sent as", words(SIGN_IN, credential.method));
      if (credential.scheme) {
        const scheme = words(SCHEME, credential.scheme);
        add("Password", `Answered ${/^(NTLM|[AEIOU])/.test(scheme) ? "an" : "a"} ${scheme} challenge. The response was tested against this client's planted passwords and not kept; its fingerprint is ${credential.response_fingerprint}`);
      } else {
        add("Password", credential.password_length === null ? "None was sent"
          : `${credential.cleartext_held ? "Held encrypted for research; an administrator can reveal it" : "Not kept"}. It was ${count(credential.password_length, "byte")} long; a repeat of the same password has the fingerprint ${credential.password_digest}`);
      }
      if (credential.shape) {
        add("Password shape", `${credential.shape.mask} (${credential.shape.classes.split("").map((c) => CLASS[c] ?? c).join(", ")})`, true);
      }
      if (credential.common) add("Common password", "Yes: one of the 10,000 most common");
      if (credential.breadcrumb) {
        add("Planted credential", `Yes: the breadcrumb ${credential.breadcrumb.file ?? credential.breadcrumb.item} planted on ${credential.breadcrumb.host}. That host's copy was read: investigate it as compromised`);
      } else if (credential.match === "elsewhere") {
        add("Planted credential", "Yes: it was planted at another client, and stolen there");
      } else if (credential.match) add("Planted credential", `Yes: ${credential.match}`, true);
      if (credential.ntlm) {
        add("NTLM", `${credential.ntlm.version}${credential.ntlm.version === "v1" ? " (a weakness: NTLMv1 should be disabled)" : ""}`);
        add("Client Windows version", credential.ntlm.os, true);
      }
    }
    if (connection) {
      add("Client sent", connection.truncated ? `More than ${count(connection.bytes_in, "byte")}; the decoy reads no more` : count(connection.bytes_in, "byte"));
      add("Decoy sent", count(connection.bytes_out, "byte"));
      add("Connection lasted", lasted(connection.duration_ms));
      add("Client version", connection.client_version, true);
      add("SHA-256 of what was read", connection.sha256, true);
      const hosted = decoy?.protocol === "decoy-host" || decoy?.protocol === "poison-watch";
      add(decoy?.protocol === "poison-watch" ? "Asked from" : "Decoy address reached", connection.local, true);
      for (const fact of connection.facts ?? []) {
        if (hosted && HOST_FACT[fact.name]) add(HOST_FACT[fact.name], words(HOST_VALUE, fact.value), true);
        else if (fact.name === "generated") add("Replies written by the self-hosted model", fact.value);
        else add(`Protocol: ${fact.name.replace(/_/g, " ")}`, fact.value, true);
      }
      add("Client tool", connection.tool ?? (connection.tool_fingerprint ? `Unknown (fingerprint ${connection.tool_fingerprint})` : null));
    }
    if (session) {
      add("Signed in to the decoy", session.logged_in ? "Yes: research capture let the client in to see what it does" : null);
      add("Attack", session.exploit && words(EXPLOIT, session.exploit));
      add("Commands", session.commands.length ? session.commands.join("\n") : null, true);
      add("Asked to fetch", session.urls.join("\n"), true);
      add("Files named", session.files.map((f) => f.sha256 ? `${f.name} (${f.sha256})` : f.name).join("\n"), true);
    }
    if (payload) {
      add("Downloaded from", payload.url, true);
      add("Written to the decoy share", payload.uploaded ?? null, true);
      add("File", `${FILE_KIND[payload.kind] ?? payload.kind}${payload.arch ? ` for ${payload.arch}` : ""}, ${count(payload.size, "byte")}. Kept unrun${payload.stored ? "" : "; retention has since removed the file"}`);
      add("SHA-256", payload.sha256, true);
      add("MD5", payload.md5, true);
      add("It points at", [...payload.domains, ...payload.ips, ...payload.urls].join("\n"), true);
      const { urlhaus, virustotal } = payload.lookups;
      if (urlhaus) add("URLhaus", urlhaus.status === "ok" ? `Known${urlhaus.signature ? `: ${urlhaus.signature}` : ""}${urlhaus.first_seen ? `, first seen ${urlhaus.first_seen}` : ""}` : "Not known");
      if (virustotal) add("VirusTotal", virustotal.known ? `${virustotal.malicious ?? 0} of ${virustotal.engines ?? 0} engines flag it${virustotal.name ? ` (${virustotal.name})` : ""}` : "Not known");
    }
    add("Seen by sensor", e.sensor, true);
  }
  if (e.outcome === "elsewhere" && credential) {
    const { breadcrumb } = credential;
    if (breadcrumb) {
      add("Stolen from", breadcrumb.host, true);
      add("The file it was in", breadcrumb.file ?? breadcrumb.title ?? breadcrumb.item, true);
    } else add("Stolen from", "The honey account named in the title");
    add("User name tried", credential.username, true);
    add("Sent as", words(SIGN_IN, credential.method));
  }
  if (decoy) {
    add("Audience", decoy.audience && words(AUDIENCE, decoy.audience));
    add("Decoy owner", decoy.owner);
    add("Exception matched", decoy.exception);
    add("Session", decoy.session, true);
  }
  if (!decoy) add("What happened", words(OUTCOME, e.outcome));
  if (log) {
    add("Read from", PROVIDER[log.provider]);
    add(log.provider === "ad" ? "Windows event" : "Event", log.event, true);
    add("Service", log.service, true);
    add("Region", log.region, true);
    add("Account named", log.user, true);
    add("Application", log.application);
    add("Client application", log.client_application);
    add("Service principal", log.service_principal);
    add("Resource", log.resource);
    add("User agent", log.user_agent, true);
    add("Error", log.error, true);
    add("Caller", log.principal, true);
    add("Caller type", log.principal_type);
    add("Caller id", log.principal_id, true);
    add("Account", log.account, true);
    add("Role the session came from", log.issuer, true);
    add("Sign-in location", log.location);
    add("Device", [log.os, log.browser].filter(Boolean).join(", "));
    add("Provider's event id", log.event_id, true);
    add("Forwarded by", log.reported_by, true);
  }
  if (agent) {
    add("Request", agent.request, true);
    add("Tool called", agent.tool, true);
    add("Client", agent.client);
    add("Key presented", agent.key && words(KEY, agent.key));
    add("API", agent.api_family && words(API_FAMILY, agent.api_family));
    add("Model asked for", agent.model, true);
    add("Request carried", [agent.message_count !== null && count(agent.message_count, "message"), agent.tool_count !== null && count(agent.tool_count, "tool")].filter(Boolean).join(", "));
    add("Streaming", agent.stream === null ? null : agent.stream ? "Asked for" : "Not asked for");
    add("Token limit asked for", agent.max_tokens === null ? null : agent.max_tokens.toLocaleString("en-US"));
    add("Skill named", agent.skill, true);
    add("Message sent", agent.part_count === null ? null : `${count(agent.part_count, "part")}, ${count(agent.part_bytes ?? 0, "byte")}. Its content is not kept`);
    add("Document form", agent.form && (FORM[agent.form as CanaryForm] ?? agent.form));
    add("Reader", agent.reader && words(READER, agent.reader));
  }
  if (lookup) {
    add("Name looked up", lookup.name, true);
    add("Record type", lookup.type, true);
    add("Labels in front of it", lookup.labels.join("."), true);
  }
  if (request) {
    // A decoy listener's request is already named above, with the decoy it reached.
    if (!decoy) add("HTTP request", [request.method, request.path].filter(Boolean).join(" "), true);
    add("Query parameter names", request.query_names.join(", "), true);
    add("User agent", request.user_agent, true);
    add("Referer", request.referer, true);
    for (const h of request.headers) add(`Header ${h.name}`, h.value, true);
    add("Authorization header", request.authorization && words(AUTHORIZATION, request.authorization));
    add("Decoy address reached", request.local ?? null, true);
    add("Answered with", request.generated ? "A page written by the self-hosted model (the path does not exist)" : null);
    if (request.body) {
      const { bytes, declared } = request.body;
      add("Request body", declared !== null && declared > bytes ? `${count(bytes, "byte")} read of ${declared.toLocaleString("en-US")} stated` : count(bytes, "byte"));
      add("SHA-256 of the body read", request.body.sha256, true);
    }
  }
  const address = lookup ? "Resolver address" : "Source address";
  // A decoy file is touched on the sensor's own host: the address of that report says nothing about who did it.
  if (e.family !== "endpoint") {
    if (e.source) rows.push({ term: address, text: e.source, mono: true, note: words(TOPOLOGY, e.source_topology) });
    else if (e.family === "cloud" || e.family === "identity") add(address, "The log names none");
  }
  if (token) {
    add("Repeats", token.repeats > 0 ? `${token.repeats} more within the same minute, counted with this hit` : null);
    add("Link preview", token.preview && `Fetched by ${token.preview}'s link-preview service, by its user agent`);
  }
  add("Received", zonedTime(e.received));
  add("Event id", e.event_id, true);
  return rows;
}

export interface Sent {
  title: string;
  text: string;
  note: string;
}

/** What the source itself sent, as blocks of text: a request body's excerpt, a connection's first bytes and their hex. */
export function sentBy(e: FindingEvidence): Sent[] {
  const blocks: Sent[] = [];
  const cut = (redacted: boolean) =>
    redacted ? " Values that look like a password were replaced by [redacted] before it was stored, so no digest of it is kept." : "";
  const body = e.request?.body;
  if (body?.excerpt)
    blocks.push({ title: "Request body, sent by the source", text: body.excerpt, note: `The first 256 characters at most. Bytes that are not printable text are shown as dots.${cut(body.redacted)}` });
  const link = e.connection;
  if (link?.excerpt)
    blocks.push({ title: "First bytes, sent by the source", text: link.excerpt, note: `The first 256 characters at most. Bytes that are not printable text are shown as dots.${cut(link.redacted)}` });
  if (link?.hex) blocks.push({ title: "The same bytes in hexadecimal", text: hexLines(link.hex), note: "The first 64 bytes at most." });
  return blocks;
}

/** Hex digits as rows of 16 bytes, each byte apart. */
export const hexLines = (hex: string) => (hex.match(/.{1,32}/g) ?? []).map((row) => (row.match(/.{1,2}/g) ?? []).join(" ")).join("\n");

/** The arguments of a tool call, one per line, as the hit kept them. */
export const argumentLines = (rows: { name: string; value: string }[]) => rows.map((a) => `${a.name}: ${a.value}`).join("\n");

/**
 * The cleartext a research sensor captured for a sign-in, for an MSSP admin: fetched only on request, and every
 * reveal is in the audit log. Hidden again on Hide; never kept in the page beyond that.
 */
function RevealPassword({ finding }: { finding: number }) {
  const [state, setState] = useState<{ step: "hidden" } | { step: "loading" } | { step: "shown"; password: string } | { step: "failed"; message: string }>({ step: "hidden" });
  async function reveal() {
    setState({ step: "loading" });
    try {
      const { password } = await api<{ password: string }>("POST", `/findings/${finding}/reveal-password`);
      setState({ step: "shown", password });
    } catch (e) {
      setState({ step: "failed", message: e instanceof ApiError && e.status === 404 ? "The password is no longer held: research retention removed it." : reason(e, "The password could not be revealed.") });
    }
  }
  return (
    <p className="handoff">
      {state.step === "shown" ? (
        <>
          <span className="mono" aria-label={`Password for finding ${finding}`}>{state.password}</span>
          <button type="button" onClick={() => setState({ step: "hidden" })}>Hide</button>
        </>
      ) : (
        <button type="button" aria-disabled={state.step === "loading"} onClick={() => state.step !== "loading" && reveal()}>Reveal password</button>
      )}
      {state.step === "failed" ? <span role="alert" className="fail">{state.message}</span> : <span className="muted">Each reveal is recorded in the audit log.</span>}
    </p>
  );
}

/** One finding's evidence, loaded when its row is opened. */
export function EvidencePanel({ finding, incident, packet, canReveal = false }: { finding: number; incident: number; packet: string; canReveal?: boolean }) {
  const { result } = useLoad<FindingEvidence>(`/findings/${finding}/evidence`);
  let body: ReactNode;
  if (result.state === "loading") body = <p role="status">Loading the evidence</p>;
  else if (result.state === "error")
    body = <p role="alert">{result.status === 404 ? "This finding's evidence is no longer kept. Retention may have removed it." : "The evidence could not be loaded."}</p>;
  else {
    const e = result.data;
    const shown = e.agent?.arguments ?? [];
    const total = e.agent?.argument_count ?? shown.length;
    body = (
      <>
        <p>{e.explanation}</p>
        {e.elsewhere && (
          <p className="note">
            {e.elsewhere.side === "planted" ? "The password was stolen at " : "It was used at "}
            <Link to={`/clients/${encodeURIComponent(e.elsewhere.client)}`}>{e.elsewhere.name}</Link>
            {e.elsewhere.incident !== null && <>: <Link to={`/incidents/${e.elsewhere.incident}`}>open its incident</Link></>}.
            {" "}Neither client sees the other's name.
          </p>
        )}
        <dl className="facts">
          {factsOf(e).map((f, n) => (
            <div key={n}>
              <dt>{f.term}</dt>
              <dd><span className={f.mono ? "mono lines" : undefined}>{f.text}</span>{f.note && <span className="muted"> ({f.note})</span>}</dd>
            </div>
          ))}
        </dl>
        {canReveal && e.credential?.cleartext_held && <RevealPassword finding={finding} />}
        {canReveal && e.payload?.stored && (
          <p className="handoff">
            <a className="button" href={`/api/v1/payloads/${e.payload.sha256}`} download={`${e.payload.sha256}.sample.gz`}>Download payload</a>
            <span className="muted">Gzipped and never opened here. It is live malware: open it only in an isolated analysis machine. Each download is recorded in the audit log.</span>
          </p>
        )}
        {shown.length > 0 && (
          <>
            <h4 className="minor" id={`arguments-${finding}`}>Tool arguments</h4>
            <pre className="block" aria-labelledby={`arguments-${finding}`} tabIndex={0}>{argumentLines(shown)}</pre>
            <p className="muted">
              {total > shown.length ? `The first ${shown.length} of ${total} arguments. ` : ""}Each value is cut to 80 characters when the call is recorded.
            </p>
          </>
        )}
        {sentBy(e).map((s, n) => (
          <div key={s.title}>
            <h4 className="minor" id={`sent-${finding}-${n}`}>{s.title}</h4>
            <pre className="block" aria-labelledby={`sent-${finding}-${n}`} tabIndex={0}>{s.text}</pre>
            <p className="muted">{s.note}</p>
          </div>
        ))}
        {e.session?.cast && e.session.cast.length > 0 && <SessionReplay finding={finding} frames={e.session.cast} />}
        <CapturePanel finding={finding} admin={canReveal} />
        <p className="muted">{e.attribution}</p>
        {(e.attack.length > 0 || e.references.length > 0) && (
          <ul className="chips" aria-label={`Techniques for finding ${finding}`}>
            {e.attack.map((t) => <li key={t}><a href={attackUrl(t)} rel="noopener noreferrer">{techniqueLabel(t, e.attack_names)}</a></li>)}
            {e.references.map((t) => <li key={t}><a href={atlasUrl(t)} rel="noopener noreferrer">{t}</a></li>)}
          </ul>
        )}
      </>
    );
  }
  return (
    <div className="evidence" id={`evidence-${finding}`} role="region" aria-label={`Evidence for finding ${finding}`}>
      {body}
      <p className="handoff">
        <a className="button" href={packet} download={`INC-${incident}-finding-${finding}-handoff.json`} aria-label={`Download the handoff packet for finding ${finding}`}>Download handoff packet</a>
        <span className="muted">The same evidence with the finding's review history, as one JSON file to hand to another team or attach to a ticket.</span>
      </p>
    </div>
  );
}

/** The line under a finding's title that says what saw it. */
export function SeenBy({ sensor, canary, token, elsewhere = false }: { sensor: string; canary: boolean; token: EvidenceToken | null; elsewhere?: boolean }) {
  if (token) return <span>Canary token: {tokenName(token)}</span>;
  return <span>{elsewhere ? "Seen at another client" : canary ? "Seen by a canary token" : `Seen by sensor ${sensor}`}</span>;
}
