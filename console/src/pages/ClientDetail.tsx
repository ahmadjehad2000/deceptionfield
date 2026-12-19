import { useEffect, useRef, useState } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";
import { api, ApiError } from "../api/client";
import type { Client, ClientRole, Connector, Org, IncidentPage, Invitation, InvitationCreated, SensorOut } from "../api/types";
import { CopyBox } from "../components/CopyBox";
import { CoverageBar } from "../components/CoverageBar";
import { useSession } from "../session";
import { ArchiveControl } from "../components/ArchiveControl";
import { useSaving } from "./setup/stepKit";
import { useLoad, type Loaded } from "../useLoad";
import { AgentsSection, isAgent } from "./client/AgentsSection";
import { AiSection } from "./client/AiSection";
import { CanariesSection } from "./client/CanariesSection";
import { ConnectorsSection } from "./client/Tripwires";
import { ReportsSection } from "./client/Reports";
import { SEVERITY, sourceOf, STATE } from "./incident/format";

interface Site { name: string; client: string }
interface Member { username: string; role: string }

const when = (iso: string) => new Date(iso).toLocaleString();
const words = (e: unknown, fallback: string) => (e instanceof ApiError && typeof e.detail === "string" ? e.detail : fallback);
const ROLE: Record<string, string> = { client_admin: "Client admin", client_viewer: "Viewer" };

/** A list section: loading, an error in words, or the rows. */
function Section<T>({ title, load, children }: { title: string; load: Loaded<T>; children: (data: T) => React.ReactNode }) {
  return (
    <section>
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
  const isOrgAdmin = me?.org_role === "mssp_admin";
  const base = `/clients/${encodeURIComponent(slug)}`;
  const client = useLoad<Client>(base);
  const sites = useLoad<Site[]>(`${base}/sites`);
  const members = useLoad<Member[]>(`${base}/members`);
  const invites = useLoad<Invitation[]>(`${base}/invitations`);
  const incidents = useLoad<IncidentPage>(`${base}/incidents?state=open&state=acknowledged&limit=5`);
  const sensors = useLoad<SensorOut[]>(`/sensors?client=${encodeURIComponent(slug)}`);
  // Only an MSSP admin may read the organization; for everyone else the client's own answer says whether AI is offered.
  const org = useLoad<Org>(isOrgAdmin ? "/org" : null);
  // Cloud connectors are for MSSP roles and the client's admin; a client viewer never asks for them.
  const connectors = useLoad<Connector[]>(me?.org_role || me?.clients[slug] === "client_admin" ? `${base}/connectors` : null);
  const heading = useRef<HTMLHeadingElement>(null);
  const headed = client.result.state === "ready";
  useEffect(() => heading.current?.focus(), [headed]);

  const canManage = members.result.state === "ready" && invites.result.state === "ready";
  const denied = members.result.state === "error" && members.result.status === 403;

  if (client.result.state === "loading") return <p role="status">Loading</p>;
  if (client.result.state === "error")
    return (
      <p role="alert">
        {client.result.status === 404 ? "This client could not be found." : "The client could not be loaded."} <Link to="/">Back to clients</Link>
      </p>
    );
  const c = client.result.data;
  // Setup is unfinished while no live sensor exists; only people who can act on the client are offered it.
  const canAct = isOrgAdmin || me?.clients[c.slug] === "client_admin";
  const noLiveSensor = sensors.result.state === "ready" && sensors.result.data.every((s) => s.retired);
  const canContinue = canAct && noLiveSensor && !c.archived;
  const aiOffered = c.ai_available ?? (org.result.state === "ready" && org.result.data.ai_provider !== "none");

  return (
    <div>
      <p><Link to="/">Clients</Link></p>
      <div className="titlebar">
        <h1 ref={heading} tabIndex={-1}>{c.name}</h1>
        {c.archived && <span className="tag">Archived</span>}
      </div>
      <p>
        <CoverageBar value={c.coverage} sites={c.sites} /> · {c.open_incidents} open {c.open_incidents === 1 ? "incident" : "incidents"}
      </p>
      <p><Link to={`${base}/monitoring`}>Monitoring</Link></p>
      {canContinue && (
        <p><Link className="button" to={`/clients/${c.slug}/onboard`}>Continue setup</Link></p>
      )}

      <Section title="Sites" load={sites.result}>
        {(rows) => (rows.length ? <ul>{rows.map((s) => <li key={s.name}>{s.name}</li>)}</ul> : <p className="muted">No sites yet.</p>)}
      </Section>

      <Section title="Incidents" load={incidents.result}>
        {(page) => (
          <>
            {page.items.length ? (
              <ul>
                {page.items.map((i) => (
                  <li key={i.id}>
                    <Link to={`/incidents/${i.id}`}>INC-{i.id}</Link> {SEVERITY[i.severity]}, {STATE[i.state].toLowerCase()} ({i.site}, {sourceOf(i)}, {i.findings} {i.findings === 1 ? "finding" : "findings"}, last seen {when(i.last_seen)})
                  </li>
                ))}
              </ul>
            ) : (
              <p className="muted">No unresolved incidents.</p>
            )}
            <p><Link to={`${base}/incidents`}>All incidents</Link></p>
          </>
        )}
      </Section>

      <Section title="Sensors" load={sensors.result}>
        {(all) => {
          const rows = all.filter((s) => !s.retired && !isAgent(s)); // Agents have their own table below.
          return rows.length ? (
            <ul>
              {rows.map((s) => (
                <li key={s.name}>
                  {s.name} at {s.site}: {s.seen ? `last seen ${when(s.seen)}` : "Not seen yet"}
                  {!s.healthy && s.seen ? " (not healthy)" : ""}
                </li>
              ))}
            </ul>
          ) : (
            <p className="muted">No sensors yet.</p>
          );
        }}
      </Section>

      {(me?.org_role || canAct) && (
        <section>
          <h2>Notifications</h2>
          <p><Link to={`${base}/destinations`}>Destinations and routing</Link></p>
        </section>
      )}

      <AgentsSection slug={c.slug} canAct={canAct} sensors={sensors.result} reloadSensors={sensors.reload} />

      <CanariesSection slug={c.slug} canAct={canAct} sites={sites.result.state === "ready" ? sites.result.data.map((s) => s.name) : []} connectors={connectors.result.state === "ready" ? connectors.result.data : null} />

      <ConnectorsSection result={connectors.result} />

      <ReportsSection slug={c.slug} canEdit={canAct} />

      <AiSection slug={c.slug} state={c.ai ?? "off"} offered={aiOffered} canEdit={canAct && !c.archived} />

      <section>
        <h2>Members and invitations</h2>
        {denied && <p>Only client admins can see members and invitations.</p>}
        {!canManage && !denied && (members.result.state === "loading" || invites.result.state === "loading") && <p role="status">Loading</p>}
        {!canManage && !denied && (members.result.state === "error" || invites.result.state === "error") && (
          <p role="alert" className="fail">Members and invitations could not be loaded.</p>
        )}
        {canManage && members.result.state === "ready" && invites.result.state === "ready" && (
          <Invites key={c.slug} slug={c.slug} members={members.result.data} initial={invites.result.data} />
        )}
      </section>

      {isOrgAdmin && !c.archived && (
        <section>
          <h2>Archive</h2>
          <ArchiveControl client={c} onChanged={() => navigate("/")} />
        </section>
      )}
    </div>
  );
}

function Invites({ slug, members, initial }: { slug: string; members: Member[]; initial: Invitation[] }) {
  const base = `/clients/${encodeURIComponent(slug)}`;
  const [rows, setRows] = useState(initial.filter((i) => i.accepted === null));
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
      {members.length ? <ul>{members.map((m) => <li key={m.username}>{m.username}: {ROLE[m.role] ?? m.role}</li>)}</ul> : <p className="muted">No members yet.</p>}

      <h3>Invitations</h3>
      {rows.length ? (
        <ul>
          {rows.map((i) => (
            <li key={i.id}>
              {ROLE[i.role] ?? i.role}, invited by {i.invited_by}, {Date.parse(i.expires) < Date.now() ? <strong>expired {when(i.expires)}</strong> : <>expires {when(i.expires)}</>}{" "}
              <button disabled={busy} onClick={() => revoke(i.id)} aria-label={`Revoke ${ROLE[i.role] ?? i.role} invitation ${i.id}`}>Revoke</button>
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
              <option value="client_viewer">Viewer</option>
              <option value="client_admin">Client admin</option>
            </select>
          </div>
          <button disabled={busy} onClick={invite}>Invite</button>
      </div>

      {token && (
        <div className="token">
          <p>Send the person this address and the token below. They open the address, paste the token and choose a username and password.</p>
          <CopyBox label="Invitation page" value={window.location.origin + "/app/invite"} rows={1} />
          <CopyBox label="Invitation token" value={token.token} rows={1} focusOnMount />
          <p>This token cannot be shown again. Send it to the person now. It expires {when(token.expires)}.</p>
          <button onClick={() => setToken(null)}>Close</button>
        </div>
      )}
    </>
  );
}
