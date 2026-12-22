import { useEffect, useMemo, useRef, useState } from "react";
import { Navigate } from "react-router-dom";
import { api, ApiError } from "../../api/client";
import type { Pack, PackEnablement, Packs } from "../../api/types";
import { Badge } from "../../components/Badge";
import { useSession } from "../../session";
import { usePageTitle } from "../../title";
import { useLoad } from "../../useLoad";
import { useSaving } from "../setup/stepKit";
import { actionText } from "./labels";

type Mode = "off" | "on" | "dry";
type Client = { slug: string; name: string };
const MODE_LABEL: Record<Mode, string> = { off: "Off", on: "On", dry: "Dry run" };
const modeOf = (row: PackEnablement | null): Mode => (!row || !row.enabled ? "off" : row.dry_run ? "dry" : "on");

/** Playbook packs, for organization members; the MSSP admin turns them on. */
export function Playbooks() {
  const { me } = useSession();
  if (me && !me.org_role) return <Navigate to="/" replace />;
  return <PlaybooksPage />;
}

function PlaybooksPage() {
  const { result, reload } = useLoad<Packs>("/packs");
  const clients = useLoad<Client[]>("/clients");
  usePageTitle("Playbooks");
  const heading = useRef<HTMLHeadingElement>(null);
  useEffect(() => heading.current?.focus(), []);
  return (
    <div>
      <h1 ref={heading} tabIndex={-1}>Playbooks</h1>
      <p className="lede">
        Packs of steps and safe automation, one per kind of incident. A pack that is on shows its checklist on every incident it applies to and
        runs its actions once on each: raising severity, notifying, opening a PSA ticket, tagging, noting, or quieting noise. Nothing touches a
        client&rsquo;s systems. Try a pack in dry run first: it writes what it would have done.
      </p>
      {result.state === "loading" && <p role="status">Loading</p>}
      {result.state === "error" && <p role="alert" className="fail">The playbooks could not be loaded.</p>}
      {result.state === "ready" && (
        <Catalogue data={result.data} clients={clients.result.state === "ready" ? clients.result.data : []} reload={reload} />
      )}
    </div>
  );
}

function Catalogue({ data, clients, reload }: { data: Packs; clients: Client[]; reload: () => void }) {
  const [show, setShow] = useState<"all" | "on" | "off">("all");
  const isOn = (p: Pack) => !!p.org?.enabled || p.clients.some((c) => c.enabled);
  const on = data.packs.filter(isOn).length;
  // By use case, as the server lists them, and those in use first within a card's place: a pack does not move when it is switched.
  const packs = useMemo(() => [...data.packs].sort((a, b) => a.use_case.localeCompare(b.use_case)), [data.packs]);
  const shown = packs.filter((p) => show === "all" || isOn(p) === (show === "on"));
  return (
    <>
      <div className="segmented" role="group" aria-label="Show">
        {([["all", `All ${data.packs.length}`], ["on", `In use ${on}`], ["off", `Off ${data.packs.length - on}`]] as const).map(([id, label]) => (
          <button key={id} type="button" aria-pressed={show === id} className={show === id ? "active" : undefined} onClick={() => setShow(id)}>{label}</button>
        ))}
      </div>
      <p className="sr">{on} of {data.packs.length} packs on for the organization or a client.</p>
      <div className="pack-list">
        {shown.map((pack) => <PackCard key={pack.id} pack={pack} data={data} clients={clients} reload={reload} />)}
      </div>
    </>
  );
}

function PackCard({ pack, data, clients, reload }: { pack: Pack; data: Packs; clients: Client[]; reload: () => void }) {
  const { busy, run } = useSaving();
  const [error, setError] = useState("");
  const [adding, setAdding] = useState("");
  const name = (slug: string | null) => clients.find((c) => c.slug === slug)?.name ?? slug ?? "";
  const notifies = pack.actions.some((a) => a.do === "notify");
  const hooks = pack.actions.some((a) => a.do === "webhook");

  async function save(client: string | null, mode: Mode, settings = (client ? pack.clients.find((c) => c.client === client) : pack.org)?.settings) {
    setError("");
    await run(async () => {
      try {
        await api("PUT", `/packs/${pack.id}/enablement`, {
          client, enabled: mode !== "off", dry_run: mode === "dry", settings: settings ?? { notify: null, webhook: null },
        });
        reload();
      } catch (e) {
        setError(e instanceof ApiError && typeof e.detail === "string" ? e.detail : "The change could not be saved.");
      }
    });
  }
  async function follow(client: string) {
    await run(async () => {
      await api("DELETE", `/packs/${pack.id}/enablement/${encodeURIComponent(client)}`);
      reload();
    });
  }

  const row = (label: string, client: string | null, current: PackEnablement | null) => {
    const mode = modeOf(current);
    const id = `${pack.id}-${client ?? "org"}`;
    const destinations = data.destinations.filter((d) => d.scope === "org" || d.client === client || client === null);
    return (
      <div className="pack-row" key={id}>
        <span className="pack-scope">{label}</span>
        {data.can_edit ? (
          <select aria-label={`${pack.title}: ${label}`} value={mode} disabled={busy} onChange={(e) => save(client, e.target.value as Mode, current?.settings)}>
            {(Object.keys(MODE_LABEL) as Mode[]).map((m) => <option key={m} value={m}>{MODE_LABEL[m]}</option>)}
          </select>
        ) : (
          <Badge tone={mode === "on" ? "ok" : mode === "dry" ? "info" : "muted"}>{MODE_LABEL[mode]}</Badge>
        )}
        {mode !== "off" && notifies && (
          <label className="inline-field small" htmlFor={`${id}-notify`}>
            Notify
            <select id={`${id}-notify`} value={current?.settings.notify ?? ""} disabled={!data.can_edit || busy}
              onChange={(e) => save(client, mode, { notify: e.target.value || null, webhook: current?.settings.webhook ?? null })}>
              <option value="">Choose a destination</option>
              {destinations.map((d) => <option key={`${d.scope}-${d.client}-${d.name}`} value={d.name}>{d.name} ({d.type})</option>)}
            </select>
          </label>
        )}
        {mode !== "off" && hooks && (
          <label className="inline-field small" htmlFor={`${id}-webhook`}>
            Webhook
            <select id={`${id}-webhook`} value={current?.settings.webhook ?? ""} disabled={!data.can_edit || busy}
              onChange={(e) => save(client, mode, { notify: current?.settings.notify ?? null, webhook: e.target.value || null })}>
              <option value="">Choose a webhook</option>
              {destinations.filter((d) => d.type === "webhook").map((d) => <option key={`${d.scope}-${d.client}-${d.name}`} value={d.name}>{d.name}</option>)}
            </select>
          </label>
        )}
        {client && data.can_edit && <button type="button" className="link-button small" disabled={busy} onClick={() => follow(client)}>Follow the organization</button>}
      </div>
    );
  };

  const without = clients.filter((c) => !pack.clients.some((row) => row.client === c.slug));
  return (
    <article className="pack" aria-labelledby={`pack-${pack.id}`}>
      <header>
        <p className="pack-case">{pack.use_case}</p>
        <h2 id={`pack-${pack.id}`}>{pack.title}</h2>
      </header>
      <p>{pack.summary}</p>
      <details>
        <summary>{pack.steps.length} steps. {pack.actions.length ? pack.actions.map(actionText).join(", ") : "Guidance only"}</summary>
        <ol className="pack-steps">{pack.steps.map((s) => <li key={s.text}>{s.text}</li>)}</ol>
        <p className="muted small mono">{pack.id} v{pack.version}</p>
        <p className="muted small">
          Applies to {[
            pack.applies_to.rules.length ? `${pack.applies_to.rules.length} rules` : "",
            pack.applies_to.techniques.length ? pack.applies_to.techniques.join(", ") : "",
            pack.applies_to.cross_client ? "sources seen at two or more clients" : "",
          ].filter(Boolean).join("; ")}, {pack.applies_to.min_severity} and above. At most {pack.limit_per_hour} actions an hour per client.
        </p>
      </details>
      <div className="pack-rows">
        {row("All clients", null, pack.org)}
        {pack.clients.map((c) => row(name(c.client), c.client, c))}
      </div>
      {data.can_edit && without.length > 0 && (
        <div className="inline-field small">
          <label htmlFor={`${pack.id}-add`}>Set for one client</label>
          <select id={`${pack.id}-add`} value={adding} disabled={busy} onChange={(e) => setAdding(e.target.value)}>
            <option value="">Choose a client</option>
            {without.map((c) => <option key={c.slug} value={c.slug}>{c.name}</option>)}
          </select>
          {adding && <button type="button" disabled={busy}
            aria-label={`${modeOf(pack.org) === "off" ? "Turn on" : "Turn off"} ${pack.title} for ${adding ? without.find((c) => c.slug === adding)?.name ?? adding : "the chosen client"}`}
            onClick={() => { void save(adding, modeOf(pack.org) === "off" ? "on" : "off", pack.org?.settings); setAdding(""); }}>
            {modeOf(pack.org) === "off" ? "Turn on for it" : "Turn off for it"}
          </button>}
        </div>
      )}
      {error && <p role="alert" className="fail">{error}</p>}
    </article>
  );
}
