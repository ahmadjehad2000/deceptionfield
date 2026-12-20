import { useEffect, useMemo, useRef, useState } from "react";

/** One terminal frame of a research session (contracts.CastFrame): ms from its start, typed ("i") or shown ("o"). */
export interface CastFrame { t: number; k: "i" | "o"; d: string }
export interface Piece { typed: boolean; text: string }

/** Pauses longer than this play as this long, as asciinema's idle limit does. */
export const IDLE_MS = 2000;
const TICK_MS = 50;
const SPEEDS = [1, 2, 8] as const;

/** The frames on the playback clock: each gap capped at IDLE_MS. */
export function timeline(frames: CastFrame[]): CastFrame[] {
  let clock = 0;
  let last = 0;
  return frames.map((f, n) => {
    clock += n === 0 ? Math.min(f.t, IDLE_MS) : Math.min(Math.max(f.t - last, 0), IDLE_MS);
    last = f.t;
    return { ...f, t: clock };
  });
}

/** What the terminal shows at `at` ms of playback: shown text as written (CR LF as a line break), typed lines
 * as the client typed them, echoed with a line break. Text only: nothing is ever interpreted as markup. */
export function screenAt(frames: CastFrame[], at: number): Piece[] {
  const out: Piece[] = [];
  for (const f of frames) {
    if (f.t > at) break;
    const text = f.k === "i" ? `${f.d}\n` : f.d.replace(/\r\n/g, "\n").replace(/\r/g, "");
    const last = out[out.length - 1];
    if (last && last.typed === (f.k === "i")) last.text += text;
    else out.push({ typed: f.k === "i", text });
  }
  return out;
}

const clock = (ms: number) => `${Math.floor(ms / 60000)}:${String(Math.floor(ms / 1000) % 60).padStart(2, "0")}`;

/** A research session played back in the evidence, with a download of its asciinema recording. */
export function SessionReplay({ finding, frames }: { finding: number; frames: CastFrame[] }) {
  const played = useMemo(() => timeline(frames), [frames]);
  const end = played.length ? played[played.length - 1].t : 0;
  const [at, setAt] = useState(end);
  const [playing, setPlaying] = useState(false);
  const [speed, setSpeed] = useState<(typeof SPEEDS)[number]>(1);
  const screen = useRef<HTMLPreElement>(null);

  useEffect(() => {
    if (!playing) return;
    const timer = window.setInterval(() => {
      setAt((now) => {
        const next = Math.min(now + TICK_MS * speed, end);
        if (next >= end) setPlaying(false);
        return next;
      });
    }, TICK_MS);
    return () => window.clearInterval(timer);
  }, [playing, speed, end]);

  useEffect(() => {
    if (screen.current) screen.current.scrollTop = screen.current.scrollHeight;
  }, [at]);

  if (played.length === 0) return null;
  const typed = frames.filter((f) => f.k === "i").length;
  function play() {
    if (at >= end) setAt(0);
    setPlaying(true);
  }
  return (
    <section className="replay" aria-labelledby={`replay-${finding}`}>
      <h4 className="minor" id={`replay-${finding}`}>Session replay</h4>
      <pre className="block terminal" ref={screen} tabIndex={0} aria-label="What the intruder saw and typed" aria-live="off">
        {screenAt(played, at).map((p, n) => (p.typed ? <span key={n} className="typed">{p.text}</span> : <span key={n}>{p.text}</span>))}
      </pre>
      <div className="replay-controls">
        {playing
          ? <button type="button" onClick={() => setPlaying(false)}>Pause</button>
          : <button type="button" onClick={play}>{at >= end ? "Replay from the start" : "Play"}</button>}
        <label>
          <span className="visually-hidden">Position</span>
          <input type="range" min={0} max={end} step={TICK_MS} value={at} aria-valuetext={`${clock(at)} of ${clock(end)}`}
            onChange={(e) => { setPlaying(false); setAt(Number(e.target.value)); }} />
        </label>
        <span className="mono" aria-hidden="true">{clock(at)} / {clock(end)}</span>
        <label>
          Speed{" "}
          <select value={speed} onChange={(e) => setSpeed(Number(e.target.value) as (typeof SPEEDS)[number])}>
            {SPEEDS.map((s) => <option key={s} value={s}>{s}×</option>)}
          </select>
        </label>
        <a className="button" href={`/api/v1/findings/${finding}/session.cast`} download={`finding-${finding}.cast`}>Download .cast</a>
      </div>
      <p className="muted">
        {typed} line{typed === 1 ? "" : "s"} typed. Pauses over {IDLE_MS / 1000} seconds play as {IDLE_MS / 1000}; passwords on a line are replaced by [redacted].
        The recording plays in asciinema too.
      </p>
    </section>
  );
}
