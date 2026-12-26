import { useState } from "react";
import { api, ApiError, download, reason } from "../../api/client";
import type { CaptureOut, Transcript } from "../../api/types";
import { useLoad } from "../../useLoad";
import { bytes } from "../agent/format";

const PER_LINE = 16;

/** Base64 to bytes. */
export function decode(data: string): Uint8Array {
  const raw = atob(data);
  const out = new Uint8Array(raw.length);
  for (let i = 0; i < raw.length; i++) out[i] = raw.charCodeAt(i);
  return out;
}

/** A hex and text dump, 16 bytes a line: "0000  48 65 6c 6c 6f  Hello". Unprintable bytes show as ".". */
export function hexdump(data: Uint8Array): string {
  const lines: string[] = [];
  for (let at = 0; at < data.length; at += PER_LINE) {
    const row = data.subarray(at, at + PER_LINE);
    const hex = Array.from(row, (b) => b.toString(16).padStart(2, "0")).join(" ").padEnd(PER_LINE * 3 - 1);
    const text = Array.from(row, (b) => (b >= 0x20 && b < 0x7f ? String.fromCharCode(b) : ".")).join("");
    lines.push(`${at.toString(16).padStart(4, "0")}  ${hex}  ${text}`);
  }
  return lines.join("\n");
}

function TranscriptView({ transcript }: { transcript: Transcript }) {
  if (transcript.turns.length === 0) return <p className="muted">The capture holds no payload: only connection set-up and acknowledgements.</p>;
  return (
    <div className="transcript">
      <p className="muted small">
        {transcript.streams.map((s, n) => `${n + 1}: ${s.protocol.toUpperCase()} ${s.client} → ${s.server}`).join("; ")}.
        {" "}{bytes(transcript.bytes)} of payload{transcript.truncated ? ", cut at the transcript limit" : ""}
        {transcript.gaps > 0 ? `; ${transcript.gaps} direction${transcript.gaps === 1 ? "" : "s"} with packets missing from the capture` : ""}.
      </p>
      <ol className="turns">
        {transcript.turns.map((t, n) => (
          <li key={n} className={`turn ${t.side}`}>
            <div className="turn-head">
              <strong>{t.side === "client" ? "Attacker" : "Decoy"}</strong>
              <span className="muted small">{transcript.streams.length > 1 ? `stream ${t.stream + 1} · ` : ""}{t.at ? new Date(t.at).toISOString().slice(11, 23) : "after a gap"}</span>
            </div>
            <pre className="block hex" tabIndex={0} aria-label={`${t.side === "client" ? "Attacker" : "Decoy"} bytes, turn ${n + 1}`}>{hexdump(decode(t.data))}</pre>
          </li>
        ))}
      </ol>
    </div>
  );
}

const said = (e: unknown, fallback: string) => (e instanceof ApiError && e.status === 404 ? "The capture is no longer kept: retention removed it." : reason(e, fallback));

/** A finding's packet capture: that it exists for anyone who reads the finding; download and transcript for an MSSP admin. */
export function CapturePanel({ finding, admin }: { finding: number; admin: boolean }) {
  const { result } = useLoad<CaptureOut[]>(`/findings/${finding}/captures`);
  const [transcript, setTranscript] = useState<{ step: "hidden" } | { step: "loading" } | { step: "shown"; data: Transcript } | { step: "failed"; message: string }>({ step: "hidden" });
  const [saving, setSaving] = useState(false);
  if (result.state !== "ready" || result.data.length === 0) return null;
  const capture = result.data[0];
  async function show() {
    setTranscript({ step: "loading" });
    try {
      setTranscript({ step: "shown", data: await api<Transcript>("GET", `/captures/${capture.id}/transcript`) });
    } catch (e) {
      setTranscript({ step: "failed", message: said(e, "The transcript could not be loaded.") });
    }
  }
  async function save() {
    setTranscript({ step: "hidden" });
    setSaving(true);
    try {
      await download(`/captures/${capture.id}`, `capture-${capture.id}.pcapng`);
    } catch (e) {
      setTranscript({ step: "failed", message: said(e, "The capture could not be downloaded.") });
    } finally {
      setSaving(false);
    }
  }
  return (
    <section className="capture" aria-labelledby={`capture-${finding}`}>
      <h4 className="minor" id={`capture-${finding}`}>Packet capture</h4>
      <p>
        {capture.packets.toLocaleString()} packet{capture.packets === 1 ? "" : "s"} ({bytes(capture.size)} compressed) captured by {capture.backend},{" "}
        {new Date(capture.first).toISOString().slice(11, 19)}&ndash;{new Date(capture.last).toISOString().slice(11, 19)} UTC.
      </p>
      {admin ? (
        <>
          <p className="handoff">
            <button type="button" aria-disabled={saving} onClick={() => !saving && void save()}>{saving ? "Downloading" : "Download pcapng"}</button>
            {transcript.step === "shown"
              ? <button type="button" onClick={() => setTranscript({ step: "hidden" })}>Hide transcript</button>
              : <button type="button" aria-disabled={transcript.step === "loading"} onClick={() => transcript.step !== "loading" && show()}>Show transcript</button>}
            {transcript.step === "failed" ? <span role="alert" className="fail">{transcript.message}</span> : <span className="muted">Each download and transcript is recorded in the audit log.</span>}
          </p>
          {transcript.step === "shown" && <TranscriptView transcript={transcript.data} />}
        </>
      ) : (
        <p className="muted small">An MSSP admin can download it or read its transcript.</p>
      )}
    </section>
  );
}
