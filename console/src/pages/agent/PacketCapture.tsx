import { useEffect, useState } from "react";
import { api, ApiError } from "../../api/client";
import type { CaptureSetupScript, PacketCaptureSettings, SensorOut, SensorStatus } from "../../api/types";
import { useSession } from "../../session";
import { useDraft } from "../../useDraft";
import { useLoad } from "../../useLoad";

type Key = keyof PacketCaptureSettings;
/** The settings an admin may change, their label, unit and range (packets.LIMITS). */
const FIELDS: [Key, string, string, number, number][] = [
  ["before_s", "Before the hit", "s", 0, 300],
  ["after_s", "After the hit", "s", 0, 600],
  ["ring_mb", "Memory ring", "MB", 8, 512],
  ["daily_mb", "Daily upload limit", "MB", 1, 2048],
  ["snaplen", "Bytes kept per packet", "B", 64, 65535],
];
const DEFAULTS: PacketCaptureSettings = { snaplen: 65535, ring_mb: 64, before_s: 30, after_s: 60, daily_mb: 200 };
type Os = CaptureSetupScript["os"];
const OSES: [Os, string][] = [["windows", "Windows"], ["macos", "macOS"], ["linux", "Linux"]];
export const osOf = (agentOs: string | undefined): Os => (agentOs === "darwin" ? "macos" : agentOs === "linux" ? "linux" : "windows");

/** Packet capture on the Settings tab: off by default; an MSSP admin turns it on, with its windows and limits. */
export function CaptureSettings({ status, reload }: { status: SensorStatus; reload: () => void }) {
  const { me } = useSession();
  const admin = me?.org_role === "mssp_admin";
  const sensor = status.sensor;
  const current = sensor.packet_capture ?? null;
  const [draft, setDraft] = useDraft<PacketCaptureSettings | null, PacketCaptureSettings>(current, (c) => c ?? DEFAULTS);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const wrong = FIELDS.find(([key, , , low, high]) => !Number.isInteger(draft[key]) || draft[key] < low || draft[key] > high);

  async function save(enabled: boolean) {
    setBusy(true);
    setError("");
    try {
      await api<SensorOut>("PUT", `/sensors/${encodeURIComponent(sensor.name)}/packet-capture`, { enabled, settings: enabled ? draft : {} });
      reload();
    } catch (e) {
      setError(e instanceof ApiError && typeof e.detail === "string" ? e.detail : "Packet capture could not be changed.");
    } finally {
      setBusy(false);
    }
  }

  return (
    <section aria-labelledby="pcap-heading">
      <h2 id="pcap-heading">Packet capture</h2>
      <p className="muted">
        Off by default. When on, the agent keeps its decoy ports&rsquo; packets in memory and, after each hit, sends the manager that conversation
        only: the attacker&rsquo;s address and that decoy port, from {draft.before_s} s before to {draft.after_s} s after. Nothing else on the host
        is captured. Captures are kept encrypted for 14 days; only an MSSP admin can download or read them, and each time is audited.
      </p>
      <p>Now: <strong>{current ? "On" : "Off"}</strong>{current && ` (${current.before_s} s before, ${current.after_s} s after, ${current.ring_mb} MB ring, ${current.daily_mb} MB a day)`}.</p>
      {admin && (
        <>
          <div className="pcap-fields">
            {FIELDS.map(([key, label, unit, low, high]) => (
              <div className="field" key={key}>
                <label htmlFor={`pcap-${key}`}>{label} ({unit})</label>
                <input id={`pcap-${key}`} type="number" min={low} max={high} step={1} value={Number.isNaN(draft[key]) ? "" : draft[key]} disabled={busy}
                  onChange={(e) => setDraft({ ...draft, [key]: e.target.valueAsNumber })} aria-describedby={`pcap-${key}-range`} />
                <span id={`pcap-${key}-range`} className="muted small">{low}&ndash;{high}</span>
              </div>
            ))}
          </div>
          {wrong && <p className="fail small">{wrong[1]}: use a whole number from {wrong[3]} to {wrong[4]}.</p>}
          <div className="actions">
            <button type="button" className="primary" disabled={busy || !!wrong} onClick={() => save(true)}>{current ? "Save" : "Turn on"}</button>
            {current && <button type="button" disabled={busy} onClick={() => save(false)}>Turn off</button>}
          </div>
          <p className="muted small">The agent starts or stops at its next sync. Check the host first on the Setup tab.</p>
        </>
      )}
      {!admin && <p className="muted small">An MSSP admin can turn it on.</p>}
      {error && <p role="alert" className="fail">{error}</p>}
    </section>
  );
}

function Download({ script }: { script: CaptureSetupScript }) {
  const [url, setUrl] = useState<string | null>(null);
  useEffect(() => {
    const made = URL.createObjectURL(new Blob([script.script], { type: "text/plain" }));
    setUrl(made);
    return () => URL.revokeObjectURL(made);
  }, [script.script]);
  return url ? <a className="button" href={url} download={script.filename}>Download {script.filename}</a> : null;
}

/** The Setup tab: the packet capture setup script for the agent's OS (any OS on request), and what the agent last said
 * of its capture backend. */
export function CaptureSetup({ status }: { status: SensorStatus }) {
  const [os, setOs] = useState<Os>(osOf(status.agent?.os));
  const { result } = useLoad<CaptureSetupScript>(`/capture-setup/${os}`);
  const backend = status.health?.capture;
  return (
    <section aria-labelledby="setup-heading">
      <h2 id="setup-heading">Packet capture setup</h2>
      <p>
        {backend
          ? backend.available
            ? <>The agent can capture with <strong>{backend.backend}</strong>.</>
            : <>The agent cannot capture yet{backend.last_error ? `: ${backend.last_error}` : ""}. Run the script below on the host.</>
          : <>The agent has not said whether it can capture. Run the script below on the host.</>}
      </p>
      <div role="radiogroup" aria-label="Operating system" className="segmented">
        {OSES.map(([id, label]) => (
          <button key={id} type="button" role="radio" aria-checked={os === id} className={os === id ? "active" : undefined} onClick={() => setOs(id)}>{label}</button>
        ))}
      </div>
      {result.state === "error" && <p className="fail">The setup script could not be loaded.</p>}
      {result.state === "ready" && (
        <>
          <ol>{result.data.steps.map((step) => <li key={step}>{step}</li>)}</ol>
          <p><Download script={result.data} /></p>
          <details>
            <summary>Show the script</summary>
            <pre className="script" tabIndex={0}>{result.data.script}</pre>
          </details>
          <p className="muted small">It exits 0 when the host is ready, 1 when it is not (the reason is on its last line) and 2 when no agent is installed.</p>
        </>
      )}
    </section>
  );
}
