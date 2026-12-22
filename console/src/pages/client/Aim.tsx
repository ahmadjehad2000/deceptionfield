import type { Accounts, SensorOut } from "../../api/types";
import { useLoad } from "../../useLoad";

/** Which agents a decoy file goes on, as the forms hold it. */
export type Aim = { to: "all" } | { to: "agents"; sensors: string[] } | { to: "groups"; groups: string[] };
/** Whose profiles an edit goes in, as typed. */
export type Whose = { who: "all" | "only" | "skip"; names: string };

export const EVERY_AGENT: Aim = { to: "all" };
export const EVERY_ACCOUNT: Whose = { who: "all", names: "" };

export function aimOf(item: { sensors?: string[]; groups?: string[] }): Aim {
  if (item.sensors?.length) return { to: "agents", sensors: item.sensors };
  if (item.groups?.length) return { to: "groups", groups: item.groups };
  return EVERY_AGENT;
}
export function whoseOf(accounts?: Accounts): Whose {
  if (accounts?.only?.length) return { who: "only", names: accounts.only.join(", ") };
  if (accounts?.skip?.length) return { who: "skip", names: accounts.skip.join(", ") };
  return EVERY_ACCOUNT;
}
const names = (text: string) => [...new Set(text.split(",").map((n) => n.trim()).filter(Boolean))];

/** The request fields for a choice: none for every agent and every account, so such a request reads as it always did. */
export function aimBody(aim: Aim, whose: Whose = EVERY_ACCOUNT) {
  return {
    ...(aim.to === "agents" ? { sensors: aim.sensors } : aim.to === "groups" ? { groups: aim.groups } : {}),
    ...(whose.who === "all" ? {} : { accounts: { [whose.who]: names(whose.names) } }),
  };
}
/** Whether a choice names something: "chosen agents" with none chosen would read as every agent. */
export function aimed(aim: Aim, whose: Whose = EVERY_ACCOUNT) {
  return (aim.to === "all" || (aim.to === "agents" ? aim.sensors : aim.groups).length > 0) && (whose.who === "all" || names(whose.names).length > 0);
}

export function aimText(item: { sensors?: string[]; groups?: string[]; accounts?: Accounts }): string {
  const on = item.sensors?.length ? item.sensors.join(", ") : item.groups?.length ? `Group ${item.groups.join(", ")}` : "Every agent";
  if (item.accounts?.only?.length) return `${on}; only ${item.accounts.only.join(", ")}`;
  if (item.accounts?.skip?.length) return `${on}; not ${item.accounts.skip.join(", ")}`;
  return on;
}

/** Pick the agents a file goes on: every one, some by name, or groups. */
export function AimFields({ id, slug, aim, onChange }: { id: string; slug: string; aim: Aim; onChange: (aim: Aim) => void }) {
  const { result } = useLoad<SensorOut[]>(`/sensors?client=${encodeURIComponent(slug)}`);
  const agents = result.state === "ready" && Array.isArray(result.data) ? result.data.filter((s) => !s.retired && s.agent) : [];
  const chosen = aim.to === "agents" ? aim.sensors : aim.to === "groups" ? aim.groups : [];
  const offered = aim.to === "agents" ? agents.map((s) => s.name) : [...new Set(agents.map((s) => s.group))].sort();
  // One that is chosen and gone (a revoked agent, an empty group) stays listed, so it can be taken off.
  const rows = [...offered, ...chosen.filter((n) => !offered.includes(n))];
  function toggle(name: string, on: boolean) {
    const next = on ? [...chosen, name] : chosen.filter((n) => n !== name);
    onChange(aim.to === "agents" ? { to: "agents", sensors: next } : { to: "groups", groups: next });
  }
  return (
    <>
      <div className="field">
        <label htmlFor={`${id}-aim`}>Goes on</label>
        <select id={`${id}-aim`} value={aim.to} onChange={(e) => onChange(e.target.value === "agents" ? { to: "agents", sensors: [] } : e.target.value === "groups" ? { to: "groups", groups: [] } : EVERY_AGENT)}>
          <option value="all">Every agent</option>
          <option value="agents">Chosen agents</option>
          <option value="groups">Agents of a group</option>
        </select>
      </div>
      {aim.to !== "all" && (
        <fieldset className="aim">
          <legend>{aim.to === "agents" ? "Agents" : "Groups"}</legend>
          {result.state === "loading" && <p role="status">Loading</p>}
          {result.state === "error" && <p role="alert" className="fail">Agents could not be loaded.</p>}
          {result.state === "ready" && rows.length === 0 && <p className="muted">This client has no agents yet.</p>}
          {rows.map((n) => (
            <label key={n} className="check"><input type="checkbox" checked={chosen.includes(n)} onChange={(e) => toggle(n, e.target.checked)} />{n}</label>
          ))}
        </fieldset>
      )}
    </>
  );
}

/** Whose profiles an edit goes in: everyone's, only the accounts named, or everyone's but theirs. */
export function WhoseFields({ id, whose, onChange }: { id: string; whose: Whose; onChange: (whose: Whose) => void }) {
  return (
    <>
      <div className="field">
        <label htmlFor={`${id}-whose`}>In the profiles of</label>
        <select id={`${id}-whose`} value={whose.who} onChange={(e) => onChange({ ...whose, who: e.target.value as Whose["who"] })}>
          <option value="all">Every account</option>
          <option value="only">Only these accounts</option>
          <option value="skip">Every account but these</option>
        </select>
      </div>
      {whose.who !== "all" && (
        <div className="field">
          <label htmlFor={`${id}-accounts`}>Account names</label>
          <input id={`${id}-accounts`} value={whose.names} placeholder="svc-backup, deploy" autoComplete="off" spellCheck={false} onChange={(e) => onChange({ ...whose, names: e.target.value })} />
        </div>
      )}
    </>
  );
}
