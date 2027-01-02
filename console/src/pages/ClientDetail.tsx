import { ExpectedSection } from "./client/ExpectedSection";
import { useEffect, useRef, useState } from "react";
import { Link, useLocation, useNavigate, useParams, useSearchParams } from "react-router-dom";
import { api, ApiError } from "../api/client";
import type { Client, ClientRole, Connector, Org, IncidentPage, Invitation, InvitationCreated, SensorOut, Site } from "../api/types";
import { ClientFrame, clientPath, type ClientTab } from "../components/ClientFrame";
import { CopyBox } from "../components/CopyBox";
import { CoverageBar } from "../components/CoverageBar";
import { useSession } from "../session";
import { ArchiveControl } from "../components/ArchiveControl";
import { useSaving } from "./setup/stepKit";
import { useLoad, type Loaded } from "../useLoad";
import { AgentsSection, isAgent } from "./client/AgentsSection";
import { BreadcrumbsSection } from "./client/BreadcrumbsSection";
import { CaptureSection } from "./client/CaptureSection";
import { AiSection } from "./client/AiSection";
import { AnyBait } from "./client/AnyBait";
import { CanaryAddress } from "./client/CanaryAddress";
import { Deception } from "./client/Deception";
import { LlmReplies } from "./client/LlmReplies";
import { KeepSection } from "./client/KeepSection";
import { PersonaSection } from "./client/Persona";
import { PlanSection } from "./client/PlanApply";
import { CanariesSection } from "./client/CanariesSection";
import { Checklist } from "./client/Checklist";
import { ConnectorsSection } from "./client/Tripwires";
import { ReportsSection } from "./client/Reports";
import { Badge, IncidentStateBadge, SeverityBadge } from "../components/Badge";
import { Table } from "../components/Table";
import { useHashScroll } from "../hash";
import { CLIENT_ROLE, siteName, sourceOf } from "../labels";
import { Time } from "../time";
import { usePageTitle } from "../title";
import { NotFound } from "../components/NotFound";

interface Member { username: string; role: string }

const words = (e: unknown, fallback: string) => (e instanceof ApiError && typeof e.detail === "string" ? e.detail : fallback);

/** A sensor's health in one badge, in the words the monitoring page uses. */
function HealthBadge({ sensor }: { sensor: SensorOut }) {
  if (!sensor.seen) return <Badge tone="muted">Never seen</Badge>;
  return sensor.healthy ? <Badge tone="ok">Healthy</Badge> : <Badge tone="warn">Not healthy</Badge>;
}

/** The tab an address asks for: its own (?tab=agents), or the one that holds the section it names (#reports). */
const HOLDS: Record<string, ClientTab> = {
  sensors: "agents", agents: "agents", capture: "agents", plan: "decoys", breadcrumbs: "decoys", "canary-tokens": "decoys", "cloud-connectors": "decoys",
  reports: "settings", ai: "settings", members: "settings", archive: "settings",
};
const TABS: ClientTab[] = ["overview", "agents", "decoys", "settings"];
function tabOf(search: URLSearchParams, hash: string): ClientTab {
  const asked = search.get("tab") as ClientTab | null;
  return asked && TABS.includes(asked) ? asked : HOLDS[decodeURIComponent(hash.slice(1))] ?? "overview";
}

/** A list section: loading, an error in words, or the rows. */
function Section<T>({ id, title, load, children }: { id: string; title: string; load: Loaded<T>; children: (data: T) => React.ReactNode }) {
  return (
    <section id={id}>
      <h2>{title}</h2>
      {load.state === "loading" && <p role="status">Loading</p>}
      {load.state === "error" && <p role="alert" className="fail">{title} could not be loaded.</p>}
      {load.state === "ready" && children(load.data)}
    </section>
  );
}

export function ClientDetail() {
  const { slug = "" } = useParams();
  return <ClientPage key={slug} slug={slug} />;
}

function ClientPage({ slug }: { slug: string }) {
  const { me } = useSession();
  const navigate = useNavigate();
  const [search] = useSearchParams();
  const { hash } = useLocation();
  const tab = tabOf(search, hash);
  const isOrgAdmin = me?.org_role === "mssp_admin";
  const base = `/clients/${encodeURIComponent(slug)}`;
  const client = useLoad<Client>(base);
  const sites = useLoad<Site[]>(`${base}/sites`);
  // Members and invitations are the client admin's and the MSSP admin's: no one else asks, so no one else gets a 403 (UI-101).
  const mayManage = isOrgAdmin || me?.clients[slug] === "client_admin";
  const members = useLoad<Member[]>(mayManage ? `${base}/members` : null);
  const invites = useLoad<Invitation[]>(mayManage ? `${base}/invitations` : null);
  const incidents = useLoad<IncidentPage>(`${base}/incidents?state=open&state=acknowledged&limit=5`);
  // The server answers 404 for the incidents of a client that has no site yet: such a client has none.
  const incidentsLoad: Loaded<IncidentPage> = incidents.result.state === "error" && incidents.result.status === 404 ? { state: "ready", data: { items: [], next_cursor: null } } : incidents.result;
  const sensors = useLoad<SensorOut[]>(`/sensors?client=${encodeURIComponent(slug)}`);
  // Only an MSSP admin may read the organization; for everyone else the client's own answer says whether AI is offered.
  const org = useLoad<Org>(isOrgAdmin ? "/org" : null);
  // Cloud connectors are for MSSP roles and the client's admin; a client viewer never asks for them.
  const connectors = useLoad<Connector[]>(me?.org_role || me?.clients[slug] === "client_admin" ? `${base}/connectors` : null);
  const heading = useRef<HTMLHeadingElement>(null);
  const headed = client.result.state === "ready";
  usePageTitle(client.result.state === "ready" ? client.result.data.name : "Client");
  useEffect(() => heading.current?.focus(), [headed, tab]);
  useHashScroll(headed); // After the heading has focus, a link to one section (#reports, say) brings it into view.

  const canManage = members.result.state === "ready" && invites.result.state === "ready";
  const denied = !mayManage || (members.result.state === "error" && members.result.status === 403);

  if (client.result.state === "loading") return <p role="status">Loading</p>;
  if (client.result.state === "error" && client.result.status === 404)
    return <NotFound title="Client not found" back={{ to: "/", label: "Back to clients" }}>No client has this name, or you do not have access to it.</NotFound>;
  if (client.result.state === "error")
    return (
      <p role="alert">
        The client could not be loaded. <Link to="/">Back to clients</Link>
      </p>
    );
  const c = client.result.data;
  // Setup is unfinished while no live sensor exists; only people who can act on the client are offered it.
  const canAct = isOrgAdmin || me?.clients[c.slug] === "client_admin";
  const noLiveSensor = sensors.result.state === "ready" && sensors.result.data.every((s) => s.retired);
  const canContinue = canAct && noLiveSensor && !c.archived;
  const aiOffered = c.ai_available ?? (org.result.state === "ready" && org.result.data.ai_provider !== "none");

  return (
    <ClientFrame slug={c.slug} name={c.name} tab={tab} heading={heading} aside={<>
      {c.archived && <Badge kind="tag" tone="muted">Archived</Badge>}
      {canContinue && <Link className="button primary" to={`/clients/${c.slug}/onboard`}>Continue setup</Link>}
    </>}>
      {tab === "overview" && (
        <div className="with-rail">
          <aside className="rail" aria-label="About this client">
            {!c.archived && <Checklist slug={c.slug} canAct={canAct} />}
            <dl className="facts-panel">
              <div><dt>Coverage</dt><dd><CoverageBar value={c.coverage} sites={c.sites} /></dd></div>
              <div>
                <dt>Incidents</dt>
                <dd>{c.open_incidents === 0 ? "No open incidents" : <Link to={`${base}/incidents`}>{c.open_incidents} open {c.open_incidents === 1 ? "incident" : "incidents"}</Link>}</dd>
              </div>
              <div><dt>Agents and sensors</dt><dd><Fleet load={sensors.result} to={clientPath(c.slug, "agents")} /></dd></div>
              <div>
                <dt>Sites</dt>
                <dd>
                  {sites.result.state === "loading" && <span role="status">Loading</span>}
                  {sites.result.state === "error" && <span role="alert" className="fail">Sites could not be loaded.</span>}
                  {sites.result.state === "ready" && (sites.result.data.length ? sites.result.data.map((s) => siteName(s.name, c.slug)).join(", ") : <span className="muted">No sites yet</span>)}
                </dd>
              </div>
            </dl>
          </aside>
          <div>
      <Section id="incidents" title="Incidents" load={incidentsLoad}>
              {(page) =>
                page.items.length ? (
                  <Table label="Unresolved incidents">
                    <thead>
                      <tr><th>Incident</th><th>Severity</th><th>State</th><th>Site</th><th>Source</th><th className="num">Findings</th><th>Last seen</th></tr>
                    </thead>
                    <tbody>
                      {page.items.map((i) => (
                        <tr key={i.id}>
                          <td className="fit"><Link to={`/incidents/${i.id}`}>INC-{i.id}</Link></td>
                          <td className="fit"><SeverityBadge severity={i.severity} /></td>
                          <td className="fit"><IncidentStateBadge state={i.state} /></td>
                          <td className="site">{siteName(i.site, c.slug)}</td>
                          <td>{sourceOf(i)}</td>
                          <td className="num">{i.findings}</td>
                          <td className="fit"><Time at={i.last_seen} /></td>
                        </tr>
                      ))}
                    </tbody>
                  </Table>
                ) : (
                  <p className="muted">No unresolved incidents.</p>
                )
              }
            </Section>
            <ExpectedSection slug={c.slug} canWithdraw={!me?.portal} />
          </div>
        </div>
      )}

      {tab === "agents" && (
        <>
          <AgentsSection slug={c.slug} canAct={canAct} sensors={sensors.result} reloadSensors={sensors.reload} />
      <Section id="sensors" title="Sensors" load={sensors.result}>
        {(all) => {
          const rows = all.filter((s) => !s.retired && !isAgent(s)); // Agents have their own table below.
          return rows.length ? (
            <Table label="Sensors">
              <thead>
                <tr><th>Sensor</th><th>Site</th><th>State</th><th>Last seen</th></tr>
              </thead>
              <tbody>
                {rows.map((s) => (
                  <tr key={s.name}>
                    <td>{s.name}</td>
                    <td className="site">{siteName(s.site, c.slug)}</td>
                    <td><HealthBadge sensor={s} /></td>
                    <td>{s.seen ? <Time at={s.seen} /> : <span className="muted">Not seen yet</span>}</td>
                  </tr>
                ))}
              </tbody>
            </Table>
          ) : (
            <p className="muted">No sensors yet.{canContinue ? " Continue setup to deploy one." : ""}</p>
          );
        }}
      </Section>
          <CaptureSection slug={c.slug} canSwitch={isOrgAdmin && !c.archived} sensors={sensors.result} reloadSensors={sensors.reload} />
        </>
      )}

      {tab === "decoys" && (
        <>
          {canAct && !c.archived && (
            <PlanSection key={c.slug} slug={c.slug} />
          )}
          {canAct && <BreadcrumbsSection slug={c.slug} canAct={canAct && !c.archived} />}
          <CanariesSection slug={c.slug} canAct={canAct} sites={sites.result.state === "ready" ? sites.result.data.map((s) => s.name) : []} connectors={connectors.result.state === "ready" ? connectors.result.data : null} />
          <ConnectorsSection result={connectors.result} />
        </>
      )}

      {tab === "settings" && (
        <div className="panel-grid sections">
          <ReportsSection slug={c.slug} canEdit={canAct} />
      <section id="members">
        <h2>Members and invitations</h2>
        {denied && <p className="muted">Only client admins can see members and invitations.</p>}
        {!canManage && !denied && (members.result.state === "loading" || invites.result.state === "loading") && <p role="status">Loading</p>}
        {!canManage && !denied && (members.result.state === "error" || invites.result.state === "error") && (
          <p role="alert" className="fail">Members and invitations could not be loaded.</p>
        )}
        {canManage && members.result.state === "ready" && invites.result.state === "ready" && (
          <Invites key={c.slug} slug={c.slug} members={members.result.data} initial={invites.result.data} />
        )}
      </section>
          {sites.result.state === "ready" && <KeepSection slug={c.slug} sites={sites.result.data} canSet={isOrgAdmin && !c.archived} onSaved={sites.reload} />}
          <Deception slug={c.slug} canAct={canAct && !c.archived} />
          <PersonaSection slug={c.slug} canAct={canAct && !c.archived} />
          <AiSection slug={c.slug} state={c.ai ?? "off"} offered={aiOffered} canEdit={canAct && !c.archived} />
          {canAct && <CanaryAddress slug={c.slug} canSet={isOrgAdmin && !c.archived} />}
          <LlmReplies slug={c.slug} canAct={canAct && !c.archived} />
          {me?.org_role && org.result.state === "ready" && org.result.data.mode !== "single" && <AnyBait slug={c.slug} canSet={isOrgAdmin && !c.archived} />}
      {isOrgAdmin && !c.archived && (
        <section id="archive">
          <h2>Archive</h2>
          <p className="muted">An archived client leaves the client list. Its data is kept and it can be restored.</p>
          <ArchiveControl client={c} onChanged={() => navigate("/")} />
        </section>
      )}
        </div>
      )}
    </ClientFrame>
  );
}

/** How many of a client's agents and sensors report, in one line. */
function Fleet({ load, to }: { load: Loaded<SensorOut[]>; to: string }) {
  if (load.state !== "ready") return <span className="muted">{load.state === "loading" ? "Loading" : "Not known"}</span>;
  const live = load.data.filter((s) => !s.retired);
  if (!live.length) return <span className="muted">None yet</span>;
  const well = live.filter((s) => s.healthy).length;
  return <Link to={to} className={well < live.length ? "tone-warn" : undefined}>{well} of {live.length} healthy</Link>;
}

function Invites({ slug, members, initial }: { slug: string; members: Member[]; initial: Invitation[] }) {
  const base = `/clients/${encodeURIComponent(slug)}`;
  const [rows, setRows] = useState(initial.filter((i) => i.accepted === null));
  const { me } = useSession();
  const [people, setPeople] = useState(members);
  const [role, setRole] = useState<ClientRole>("client_viewer");
  const [token, setToken] = useState<InvitationCreated | null>(null);
  const [error, setError] = useState("");
  const { busy, run } = useSaving();
  const alertRef = useRef<HTMLParagraphElement>(null);
  useEffect(() => {
    if (error) alertRef.current?.focus();
  }, [error]);
  async function invite() {
    setError("");
    await run(async () => {
      try {
        const made = await api<InvitationCreated>("POST", `${base}/invitations`, { role });
        setToken(made);
        const fresh = await api<Invitation[]>("GET", `${base}/invitations`).catch(() => null);
        if (fresh) setRows(fresh.filter((i) => i.accepted === null));
      } catch (e) {
        if (e instanceof ApiError && e.status === 403) setError("You do not have permission to invite people to this client.");
        else setError(words(e, "The invitation could not be created."));
      }
    });
  }
  async function remove(username: string) {
    if (!window.confirm(`Remove ${username} from this client? They lose access at once; what they did stays in the history.`)) return;
    setError("");
    await run(async () => {
      try {
        await api("DELETE", `${base}/members/${encodeURIComponent(username)}`);
        setPeople((p) => p.filter((m) => m.username !== username));
      } catch (e) {
        setError(words(e, "The person could not be removed."));
      }
    });
  }
  async function revoke(id: number) {
    setError("");
    await run(async () => {
      try {
        await api("DELETE", `${base}/invitations/${id}`);
        setRows((r) => r.filter((i) => i.id !== id));
      } catch (e) {
        setError(words(e, "The invitation could not be revoked."));
      }
    });
  }

  return (
    <>
      <h3>Members</h3>
      {people.length ? (
        <ul className="rows" aria-label="Members">
          {people.map((m) => (
            <li key={m.username}>
              <span>{m.username}</span> <Badge kind="tag" tone="muted">{CLIENT_ROLE[m.role as ClientRole] ?? m.role}</Badge>
              {m.username !== me?.username && <button type="button" className="danger push" disabled={busy} onClick={() => void remove(m.username)} aria-label={`Remove ${m.username} from this client`}>Remove</button>}
            </li>
          ))}
        </ul>
      ) : (
        <p className="muted">No one at this client has an account yet. Your organization's own staff reach this client through their organization role and are not listed here. Invite a person below to give them access.</p>
      )}

      <h3>Invitations</h3>
      {rows.length ? (
        <ul className="rows" aria-label="Open invitations">
          {rows.map((i) => (
            <li key={i.id}>
              <Badge kind="tag" tone="muted">{CLIENT_ROLE[i.role] ?? i.role}</Badge>
              <span>Invited by {i.invited_by}</span>
              {Date.parse(i.expires) < Date.now() ? <strong>expired <Time at={i.expires} /></strong> : <span className="muted">expires <Time at={i.expires} /></span>}
              <button className="danger push" disabled={busy} onClick={() => revoke(i.id)} aria-label={`Revoke ${CLIENT_ROLE[i.role] ?? i.role} invitation ${i.id}`}>Revoke</button>
            </li>
          ))}
        </ul>
      ) : (
        <p className="muted">No open invitations.</p>
      )}

      {error && <p ref={alertRef} tabIndex={-1} role="alert" className="fail">{error}</p>}

      <div className="invite">
        <div className="field">
          <label htmlFor="invite-role">Role</label>
          <select id="invite-role" value={role} onChange={(e) => setRole(e.target.value as ClientRole)}>
            <option value="client_viewer">Viewer (read-only portal)</option>
            <option value="client_admin">Client admin</option>
          </select>
        </div>
        <button className="primary" disabled={busy} onClick={invite}>Invite</button>
      </div>

      {token && (
        <div className="token">
          <p>Send the person this address and the token below. They open the address, paste the token and choose a username and password.</p>
          <CopyBox label="Invitation page" value={window.location.origin + "/app/invite"} rows={1} />
          <CopyBox label="Invitation token" value={token.token} rows={1} focusOnMount />
          <p>This token cannot be shown again. Send it to the person now. It expires <Time at={token.expires} />.</p>
          <button onClick={() => setToken(null)}>Close</button>
        </div>
      )}
    </>
  );
}
