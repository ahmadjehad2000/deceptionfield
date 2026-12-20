import { useEffect, useRef, useState } from "react";
import { api } from "../../api/client";
import type { Deployment } from "../../api/types";
import { CopyBox } from "../../components/CopyBox";
import { Field } from "../../components/Field";
import { useLoad } from "../../useLoad";
import { useSaving, useStepFocus } from "../setup/stepKit";
import { AgentKit } from "./AgentKit";
import { RmmKit } from "./RmmKit";
import { startTrip } from "./trip";
import { apiMessage } from "./words";

interface Sensor {
  name: string;
  site: string;
  retired: boolean;
}
export interface Kit {
  deployment: Deployment;
  replaced: boolean;
}
/** What this visit placed: a Docker sensor (named up front) or an agent (named only once it enrols). */
export type Placed =
  | { kind: "docker"; site: string; sensor: string; tryPath: string | null }
  | { kind: "agent"; site: string; sensor: string | null; tryPath: string | null };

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

export function KitStep({ slug, kit, tryPath, onKit, onNext, onBack, onPlaced, onSkip }: { slug: string; kit: Kit | null; tryPath: string | null; onKit: (k: Kit) => void; onNext: () => void; onBack: () => void; onPlaced: (p: Placed) => void; onSkip?: () => void }) {
  const sensors = useLoad<Sensor[]>(`/sensors?client=${encodeURIComponent(slug)}`);
  const problemWith = (value: string) => {
    if (!/^[a-z][a-z0-9-]*$/.test(value)) return "Use lowercase letters, digits and hyphens, starting with a letter.";
    if (`${slug}-${value}-net`.length > 50) return "Too long: the sensor name, client-site-net, can have at most 50 characters.";
    return null;
  };
  const [how, setHow] = useState<{ kind: "choosing"; draft: "agent" | "rmm" | "docker" } | { kind: "agent" } | { kind: "rmm" } | { kind: "docker" }>({ kind: "choosing", draft: "agent" });
  const [site, setSite] = useState("hq");
  const [known, setKnown] = useState<string | null>(null); // site suffix of a sensor that already exists
  const [asking, setAsking] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const { busy, run } = useSaving();
  const { heading, root, problem } = useStepFocus();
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

  const live = sensors.result.state === "ready" ? sensors.result.data.find((s) => !s.retired && s.site.startsWith(slug + "-")) : undefined;
  const existing = known ?? (live ? live.site.slice(slug.length + 1) : null);
  const placed = (d: Deployment) => onPlaced({ kind: "docker", site: d.site, sensor: d.sensor, tryPath: d.try_path });

  async function deploy(target: string, replace: boolean) {
    await run(async () => {
      setError(null);
      const since = new Date().toISOString();
      try {
        const deployment = await api<Deployment>("POST", `/clients/${encodeURIComponent(slug)}/deployment`, replace ? { site: target, replace: true } : { site: target });
        startTrip(slug, since);
        onKit({ deployment, replaced: replace });
        setKnown(null);
        placed(deployment);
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

  if (!kit && sensors.result.state === "loading")
    return (
      <div ref={root}>
        <h2 ref={heading} tabIndex={-1}>Deploy a sensor</h2>
        <p role="status">Loading</p>
      </div>
    );

  if (kit) {
    const d = kit.deployment;
    return (
      <div ref={root}>
        <h2 ref={heading} tabIndex={-1}>{kit.replaced ? "Your new deployment kit" : "Your deployment kit"}</h2>
        <p role="alert" className="fail">The key is shown once. Download both files now: it cannot be shown again, and a lost key means generating another kit.</p>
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
        <p>Then request <code>{d.try_path}</code> on port 18721 of the sensor host. The next step waits for it.</p>
        <div className="actions">
          <button type="button" onClick={onNext}>Continue to trip test</button>
        </div>
      </div>
    );
  }

  if (existing !== null) {
    const name = `${slug}-${existing}`;
    return (
      <div ref={root}>
        <h2 ref={heading} tabIndex={-1}>Deploy a sensor</h2>
        <p>
          A sensor is already deployed for <strong>{name}</strong>. Its key cannot be shown again.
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
        <div className="actions">
          <button type="button" onClick={onBack}>Back</button>
          <button type="button" onClick={() => { onPlaced({ kind: "docker", site: name, sensor: live?.name ?? `${name}-net`, tryPath: null }); onNext(); }}>Continue to trip test</button>
        </div>
      </div>
    );
  }

  if (how.kind === "choosing") {
    const draft = how.draft;
    return (
      <div ref={root}>
        <h2 ref={heading} tabIndex={-1}>Deploy a sensor</h2>
        <fieldset>
          <legend>How will you deploy?</legend>
          <label className="check">
            <input type="radio" name="deploy" checked={draft === "agent"} onChange={() => setHow({ kind: "choosing", draft: "agent" })} /> Agent (recommended)
          </label>
          <label className="check">
            <input type="radio" name="deploy" checked={draft === "rmm"} onChange={() => setHow({ kind: "choosing", draft: "rmm" })} /> Deploy with your RMM
          </label>
          <label className="check">
            <input type="radio" name="deploy" checked={draft === "docker"} onChange={() => setHow({ kind: "choosing", draft: "docker" })} /> Docker sensor
          </label>
        </fieldset>
        <div className="actions">
          <button type="button" onClick={onBack}>Back</button>
          <button type="button" className="primary" onClick={() => setHow({ kind: draft })}>Continue</button>
          {onSkip && <button type="button" className="link-button" onClick={onSkip}>Skip: deploy later from the client page</button>}
        </div>
      </div>
    );
  }

  if (how.kind === "agent") return <AgentKit slug={slug} tryPath={tryPath} onPlaced={onPlaced} onNext={onNext} onBack={() => setHow({ kind: "choosing", draft: "agent" })} />;

  if (how.kind === "rmm") return <RmmKit slug={slug} tryPath={tryPath} onPlaced={onPlaced} onNext={onNext} onBack={() => setHow({ kind: "choosing", draft: "rmm" })} />;

  return (
    <div ref={root}>
      <h2 ref={heading} tabIndex={-1}>Deploy a sensor</h2>
      <p>The kit holds a sensor key and a command that starts a network sensor. The key is shown once.</p>
      <Field label="Site name" hint={`The site will be named ${slug}-${site || "…"}.`} error={site ? problemWith(site) ?? undefined : undefined}>
        {(id) => <input id={id} value={site} onChange={(e) => setSite(e.target.value.toLowerCase())} autoComplete="off" spellCheck={false} />}
      </Field>
      {error && <p role="alert" className="fail" tabIndex={-1} data-problem>{error}</p>}
      <div className="actions">
        <button type="button" onClick={onBack} disabled={busy}>Back</button>
        <button type="button" className="primary" onClick={() => deploy(site, false)} disabled={busy || !!problemWith(site)}>Generate deployment kit</button>
      </div>
    </div>
  );
}
