import { useEffect, useRef, useState, type ReactNode } from "react";
import { api } from "../../api/client";
import type { Deployment, Plan, SensorOut } from "../../api/types";
import { CopyBox } from "../../components/CopyBox";
import { Field } from "../../components/Field";
import { useLoad } from "../../useLoad";
import { useSaving, useStepFocus } from "../setup/stepKit";
import { AgentKit } from "./AgentKit";
import { Progress } from "./Progress";
import { RmmKit } from "./RmmKit";
import { startTrip } from "./trip";
import { apiMessage } from "./words";

export interface Kit {
  deployment: Deployment;
  replaced: boolean;
}
/** What this visit placed: a Docker sensor (named up front) or an agent (named only once it enrols). */
export type Placed =
  | { kind: "docker"; site: string; sensor: string; tryPath: string | null }
  | { kind: "agent"; site: string; sensor: string | null; tryPath: string | null; many?: boolean };

const ALREADY = /already deployed/i;

/** Download links, one per file, built from the response held in memory only. */
function Downloads({ files }: { files: Record<string, string> }) {
  const [links, setLinks] = useState<{ name: string; url: string }[]>([]);
  useEffect(() => {
    const made = Object.entries(files).map(([name, text]) => ({ name, url: URL.createObjectURL(new Blob([text], { type: "text/plain" })) }));
    setLinks(made);
    return () => made.forEach((l) => URL.revokeObjectURL(l.url));
  }, [files]);
  return (
    <ul>
      {links.map((l) => (
        <li key={l.name}>
          <a href={l.url} download={l.name}>Download {l.name}</a>
        </li>
      ))}
    </ul>
  );
}

const WAYS = [
  { id: "agent", label: "Agent", hint: "One command on Linux, Windows or macOS. For most machines." },
  { id: "rmm", label: "Your RMM", hint: "One script for many machines at once." },
  { id: "docker", label: "Docker sensor", hint: "A container with network decoys only: no files, no bait." },
] as const;
type Way = (typeof WAYS)[number]["id"];

/** What the machine will show and hold, before anything is installed. */
function Decoys({ plan, onReview }: { plan: Plan; onReview: () => void }) {
  const pages = plan.items.filter((i) => i.surface === "network");
  const files = plan.items.filter((i) => i.surface === "endpoint");
  return (
    <div className="strip">
      <div>
        <h3>{plan.saved ? "The decoys" : "Suggested decoys"}: {pages.length} {pages.length === 1 ? "page" : "pages"} on port 18721{files.length > 0 && `, ${files.length} ${files.length === 1 ? "file" : "files"} on disk`}</h3>
        <p className="muted">{plan.items.map((i) => i.title).join(", ")}</p>
      </div>
      <button type="button" onClick={onReview}>Review the decoys</button>
    </div>
  );
}

/** Install, on one screen: what goes on the machine, one way to put it there, then its arrival as it happens. */
export function KitStep({ slug, plan, kit, placed, ready, onKit, onPlaced, onReview, onDone, onSkip }: { slug: string; plan: Plan; kit: Kit | null; placed: Placed | null; ready: () => Promise<void>; onKit: (k: Kit | null) => void; onPlaced: (p: Placed | null) => void; onReview: () => void; onDone: (verified: boolean, sensor?: string) => void; onSkip: () => void }) {
  const sensors = useLoad<SensorOut[]>(`/sensors?client=${encodeURIComponent(slug)}`);
  const [way, setWay] = useState<Way>("agent");
  const [round, setRound] = useState(0); // Starting again clears the form of the way that was used.
  const { heading, root } = useStepFocus();
  // The first restricted page is the one to test with: asking for it is what raises a finding.
  const tryPath = plan.items.flatMap((i) => (i.surface === "network" && i.audience === "restricted" ? [i.path] : []))[0] ?? null;
  const live = sensors.result.state === "ready" ? sensors.result.data.filter((s) => !s.retired) : [];
  const docker = live.find((s) => !s.agent && s.site.startsWith(slug + "-"));
  const after = placed && <Progress key={`${round}/${placed.sensor}`} slug={slug} placed={placed} path={placed.tryPath} onDone={onDone} />;

  return (
    <div ref={root}>
      <h2 ref={heading} tabIndex={-1}>Install on a machine</h2>
      {!placed && (
        <>
          <Decoys plan={plan} onReview={onReview} />
          {live.length > 0 && <p className="muted">Already here: {live.slice(0, 5).map((s) => s.name).join(", ")}{live.length > 5 && ` and ${live.length - 5} more`}. This adds another.</p>}
          <fieldset className="choices">
            <legend>How do you want to install it?</legend>
            {WAYS.map((w) => (
              <label key={w.id}>
                <input type="radio" name="deploy" checked={way === w.id} onChange={() => setWay(w.id)} aria-labelledby={`way-${w.id}-name`} aria-describedby={`way-${w.id}`} />
                <span><strong id={`way-${w.id}-name`}>{w.label}</strong><small id={`way-${w.id}`} className="muted">{w.hint}</small></span>
              </label>
            ))}
          </fieldset>
        </>
      )}
      {way === "agent" && <AgentKit key={round} slug={slug} tryPath={tryPath} ready={ready} onPlaced={onPlaced} after={after} />}
      {way === "rmm" && <RmmKit key={round} slug={slug} tryPath={tryPath} ready={ready} onPlaced={onPlaced} after={after} />}
      {way === "docker" && (sensors.result.state === "loading"
        ? <p role="status">Loading</p>
        : <DockerKit key={round} slug={slug} kit={kit} existing={docker ? { name: docker.name, site: docker.site.slice(slug.length + 1) } : null} tryPath={tryPath} ready={ready} onKit={onKit} onPlaced={onPlaced} after={after} />)}
      <p className="muted">
        {placed
          ? <button type="button" className="link-button" onClick={() => { onPlaced(null); onKit(null); setRound(round + 1); }}>Install another way, or on another machine</button>
          : <button type="button" className="link-button" onClick={onSkip}>Install later</button>}
      </p>
    </div>
  );
}

function DockerKit({ slug, kit, existing: live, tryPath, ready, onKit, onPlaced, after }: { slug: string; kit: Kit | null; existing: { name: string; site: string } | null; tryPath: string | null; ready: () => Promise<void>; onKit: (k: Kit) => void; onPlaced: (p: Placed) => void; after: ReactNode }) {
  const problemWith = (value: string) => {
    if (!/^[a-z][a-z0-9-]*$/.test(value)) return "Use lowercase letters, digits and hyphens, starting with a letter.";
    if (`${slug}-${value}-net`.length > 50) return "Too long: the sensor name, client-site-net, can have at most 50 characters.";
    return null;
  };
  const [site, setSite] = useState("hq");
  const [known, setKnown] = useState<string | null>(null); // site suffix of a sensor that already exists
  const [asking, setAsking] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const { busy, run } = useSaving();
  const { root, problem } = useStepFocus();
  const heading = useRef<HTMLHeadingElement>(null);
  const dialog = useRef<HTMLDivElement>(null);
  const trigger = useRef<HTMLButtonElement>(null);
  const returnFocus = useRef(false);
  useEffect(() => {
    if (asking) dialog.current?.querySelector<HTMLElement>("button")?.focus();
    else if (returnFocus.current) {
      returnFocus.current = false;
      trigger.current?.focus();
    }
  }, [asking]);

  useEffect(() => {
    if (kit) heading.current?.focus();
  }, [kit]);
  const existing = known ?? live?.site ?? null;

  async function deploy(target: string, replace: boolean) {
    await run(async () => {
      setError(null);
      const since = new Date().toISOString();
      try {
        if (!replace) await ready();
        const deployment = await api<Deployment>("POST", `/clients/${encodeURIComponent(slug)}/deployment`, replace ? { site: target, replace: true } : { site: target });
        startTrip(slug, since);
        onKit({ deployment, replaced: replace });
        setKnown(null);
        onPlaced({ kind: "docker", site: deployment.site, sensor: deployment.sensor, tryPath: deployment.try_path });
      } catch (e) {
        const said = apiMessage(e, "The kit could not be generated.");
        if (!replace && ALREADY.test(said)) setKnown(target);
        else {
          setError(said);
          problem();
        }
      } finally {
        returnFocus.current = true;
        setAsking(false);
      }
    });
  }

  if (kit) {
    const d = kit.deployment;
    return (
      <div ref={root}>
        <h3 ref={heading} tabIndex={-1}>{kit.replaced ? "Your new deployment kit" : "Your deployment kit"}</h3>
        <p className="note">The key is shown once. Download both files now: it cannot be shown again, and a lost key means generating another kit.</p>
        <p>Site <strong>{d.site}</strong>, sensor <strong>{d.sensor}</strong>.</p>
        <Downloads files={d.files} />
        {kit.replaced ? (
          <p>
            The old key no longer works. On the sensor host, overwrite <code>sensor/sensor.key</code> with the new <code>sensor.key</code>. The file must stay owned by uid 10001 with mode 0600: write it as root, with sudo or a root container as in the install guide. Do not run the command again: the running sensor re-reads the file.
          </p>
        ) : (
          <>
            <p>Save both files in a directory named <code>sensor</code> and run this from its parent directory on the sensor host.</p>
            <CopyBox label="Command to run on the sensor host" value={d.command} />
          </>
        )}
        {after}
      </div>
    );
  }

  if (existing !== null) {
    const name = `${slug}-${existing}`;
    return (
      <div ref={root}>
        <p>
          A Docker sensor is already deployed for <strong>{name}</strong>. Its key cannot be shown again.
        </p>
        {error && <p role="alert" className="fail" tabIndex={-1} data-problem>{error}</p>}
        {!asking && <button type="button" ref={trigger} onClick={() => setAsking(true)} disabled={busy}>Generate a new kit</button>}
        {asking && (
          <div role="alertdialog" aria-labelledby="replace-q" ref={dialog} className="confirm">
            <p id="replace-q">
              Generate a new kit for {name}? The old key stops working at once, so the running sensor will be refused until you overwrite <code>sensor/sensor.key</code> on its host with the new key (it must stay owned by uid 10001, mode 0600: write it as root, with sudo or a root container). Do not run the command again: the running sensor re-reads the file. The decoys already applied stay as they are, even if the plan has changed.
            </p>
            <button type="button" onClick={() => { returnFocus.current = true; setAsking(false); }}>Cancel</button>{" "}
            <button type="button" className="danger" disabled={busy} onClick={() => deploy(existing, true)}>Generate new kit</button>
          </div>
        )}
        {after ?? (
          <div className="actions">
            <button type="button" className="primary" onClick={() => onPlaced({ kind: "docker", site: name, sensor: live?.name ?? `${name}-net`, tryPath })}>Test the running sensor</button>
          </div>
        )}
      </div>
    );
  }

  return (
    <div ref={root}>
      <p className="muted">The kit holds a sensor key and a command that starts a network sensor. The key is shown once.</p>
      <Field label="Site name" hint={`The site will be named ${slug}-${site || "…"}.`} error={site ? problemWith(site) ?? undefined : undefined}>
        {(id) => <input id={id} value={site} onChange={(e) => setSite(e.target.value.toLowerCase())} autoComplete="off" spellCheck={false} />}
      </Field>
      {error && <p role="alert" className="fail" tabIndex={-1} data-problem>{error}</p>}
      <div className="actions">
        <button type="button" className="primary" onClick={() => deploy(site, false)} disabled={busy || !!problemWith(site)}>Get the deployment kit</button>
      </div>
    </div>
  );
}
