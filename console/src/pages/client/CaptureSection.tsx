import { useState } from "react";
import { api, ApiError } from "../../api/client";
import type { CaptureLevel, SensorOut } from "../../api/types";
import { Badge } from "../../components/Badge";
import { Table } from "../../components/Table";
import { siteName } from "../../labels";
import type { Loaded } from "../../useLoad";

const LEVEL: Record<CaptureLevel, string> = { research: "Research", standard: "Standard" };
/** The choices of the switch: a sensor's own level, or "" to follow the host default. */
const CHOICES: [string, string][] = [["", "Host default"], ["research", "Research"], ["standard", "Standard"]];

/**
 * What each sensor's protocol decoys keep of a sign-in and of what the client did after it. Research capture (the
 * default) keeps the cleartext of a password sent in clear, encrypted and for a limited time, and the commands
 * typed into a decoy; standard keeps the user name, the password's length, shape and keyed digest. Only an MSSP
 * admin switches it.
 */
export function CaptureSection({ slug, canSwitch, sensors, reloadSensors }: { slug: string; canSwitch: boolean; sensors: Loaded<SensorOut[]>; reloadSensors: () => void }) {
  const [saving, setSaving] = useState<string | null>(null);
  const [failed, setFailed] = useState<string | null>(null);
  const live = sensors.state === "ready" ? sensors.data.filter((s) => !s.retired) : [];
  const research = live.filter((s) => s.capture === "research");

  async function choose(sensor: SensorOut, value: string) {
    setSaving(sensor.name);
    setFailed(null);
    try {
      await api<SensorOut>("PUT", `/sensors/${encodeURIComponent(sensor.name)}/capture`, { capture: value || null });
      reloadSensors();
    } catch (e) {
      setFailed(e instanceof ApiError && typeof e.detail === "string" ? e.detail : `The capture level of ${sensor.name} could not be changed.`);
    } finally {
      setSaving(null);
    }
  }

  return (
    <section id="capture">
      <h2>What decoys capture</h2>
      {sensors.state === "loading" && <p role="status">Loading</p>}
      {sensors.state === "error" && <p role="alert" className="fail">Capture levels could not be loaded.</p>}
      {sensors.state === "ready" && !live.length && <p className="muted">Nothing to set until a sensor or agent is deployed.</p>}
      {research.length > 0 && (
        <p className="note">
          Research capture is on for {research.length === live.length ? "every sensor" : `${research.length} of ${live.length} sensors`}: protocol decoys keep the passwords sent to them in clear (encrypted, shown only through an audited reveal) and the commands typed into them, for the retention period set on the manager. Standard keeps the user name and the password's length and shape only.
        </p>
      )}
      {live.length > 0 && (
        <Table label="Capture levels">
          <thead>
            <tr><th>Sensor</th><th>Site</th><th>Capture</th>{canSwitch && <th>Setting</th>}</tr>
          </thead>
          <tbody>
            {live.map((s) => (
              <tr key={s.name}>
                <td>{s.name}</td>
                <td className="site">{siteName(s.site, slug)}</td>
                <td>
                  <Badge tone={s.capture === "research" ? "warn" : "muted"}>{LEVEL[s.capture] ?? s.capture}</Badge>
                  {s.capture_own === null && <span className="muted"> (host default)</span>}
                </td>
                {canSwitch && (
                  <td>
                    <select aria-label={`Capture level of ${s.name}`} value={s.capture_own ?? ""} disabled={saving !== null} onChange={(e) => choose(s, e.target.value)}>
                      {CHOICES.map(([value, label]) => <option key={value} value={value}>{label}</option>)}
                    </select>
                  </td>
                )}
              </tr>
            ))}
          </tbody>
        </Table>
      )}
      {failed && <p role="alert" className="fail">{failed}</p>}
    </section>
  );
}
