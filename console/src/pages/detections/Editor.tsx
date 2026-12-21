import { useEffect, useMemo, useRef, useState, type UIEvent } from "react";
import { Link, Navigate, useNavigate, useParams } from "react-router-dom";
import { api, ApiError } from "../../api/client";
import type { Backtest, Detection, DetectionInvalid, Detections, DetectionValid } from "../../api/types";
import { SeverityBadge } from "../../components/Badge";
import { Table } from "../../components/Table";
import { useSession } from "../../session";
import { Time } from "../../time";
import { usePageTitle } from "../../title";
import { useLoad } from "../../useLoad";
import { sourcePath } from "../Sources";
import { useSaving } from "../setup/stepKit";
import { DetectionState, detectionPath } from "./Detections";
import { NotFound } from "../../components/NotFound";

export const TEMPLATE = `id: my-detection
title: Describe what it found
severity: high                # low | medium | high | critical
attack: [T1110]               # ATT&CK technique ids
why: >-
  What happened, and why it matters, in a sentence or two.
match:                        # every entry must hold
  protocol: smb
  credential.user|in: [administrator, admin]
# any:                        # at least one entry holds
# not:                        # no entry holds
# threshold: {count: 5, within: 10m, by: peer}
`;

type Check =
  | { step: "idle" }
  | { step: "valid"; result: DetectionValid }
  | { step: "invalid"; problem: DetectionInvalid }
  | { step: "failed"; message: string };

const DAYS = [7, 30, 90];

/** Reads an API error as a detection problem, with its line where the server knows it. */
function problemOf(e: unknown): DetectionInvalid | null {
  if (!(e instanceof ApiError) || typeof e.detail !== "string") return null;
  const body = e.body as Partial<DetectionInvalid> | undefined;
  const problems = Array.isArray(body?.problems)
    ? body.problems.filter((p) => typeof p?.message === "string").map((p) => ({ message: p.message, line: typeof p.line === "number" ? p.line : null }))
    : undefined;
  return { detail: e.detail, line: typeof body?.line === "number" ? body.line : null, problems };
}

export function DetectionEditor() {
  const { me } = useSession();
  const { slug } = useParams();
  if (me && !me.org_role) return <Navigate to="/" replace />;
  return <EditorPage slug={slug ?? null} />;
}

function EditorPage({ slug }: { slug: string | null }) {
  const list = useLoad<Detections>("/detections");
  const one = useLoad<Detection>(slug ? detectionPath(slug) : null);
  usePageTitle(slug ? "Detection" : "New detection");
  if (list.result.state === "error" || one.result.state === "error") {
    const missing = one.result.state === "error" && one.result.status === 404;
    if (missing) return <NotFound title="Detection not found" back={{ to: "/detections", label: "Back to detections" }}>No detection has this id.</NotFound>;
    return <p role="alert" className="fail">The detection could not be loaded.</p>;
  }
  if (list.result.state !== "ready" || (slug && one.result.state !== "ready")) return <p role="status">Loading</p>;
  const detection = one.result.state === "ready" ? one.result.data : null;
  return <Form key={detection?.version ?? "new"} data={list.result.data} detection={detection} reload={one.reload} />;
}

function Form({ data, detection, reload }: { data: Detections; detection: Detection | null; reload: () => void }) {
  const navigate = useNavigate();
  const [text, setText] = useState(detection?.yaml ?? TEMPLATE);
  const [check, setCheck] = useState<Check>({ step: "idle" });
  const [days, setDays] = useState(30);
  const [backtest, setBacktest] = useState<Backtest | null>(null);
  const [notice, setNotice] = useState("");
  const { busy, run } = useSaving();
  const heading = useRef<HTMLHeadingElement>(null);
  const gutter = useRef<HTMLPreElement>(null);
  const alertRef = useRef<HTMLDivElement>(null);
  useEffect(() => heading.current?.focus(), []);
  useEffect(() => {
    if (check.step === "invalid" || check.step === "failed") alertRef.current?.focus();
  }, [check]);

  const fromFiles = detection?.source === "file";
  const canSave = data.can_edit && !fromFiles;
  const lines = useMemo(() => Math.max(text.split("\n").length, 12), [text]);
  const badLines = new Set(check.step === "invalid"
    ? (check.problem.problems?.length ? check.problem.problems.map((p) => p.line) : [check.problem.line]).filter((n): n is number => n !== null)
    : []);
  const badLine = badLines.size > 0;
  const edit = (value: string) => {
    setText(value);
    setCheck({ step: "idle" });
    setNotice("");
  };
  const syncGutter = (e: UIEvent<HTMLTextAreaElement>) => {
    if (gutter.current) gutter.current.scrollTop = e.currentTarget.scrollTop;
  };

  async function call<T>(work: () => Promise<T>): Promise<T | undefined> {
    try {
      return await work();
    } catch (e) {
      const problem = problemOf(e);
      if (problem && e instanceof ApiError && e.status === 422) setCheck({ step: "invalid", problem });
      else setCheck({ step: "failed", message: e instanceof ApiError && typeof e.detail === "string" ? e.detail : "The request failed." });
      return undefined;
    }
  }

  const validate = () => run(() => call(async () => {
    setCheck({ step: "valid", result: await api<DetectionValid>("POST", "/detections/validate", { yaml: text }) });
  }));
  const test = () => run(() => call(async () => {
    setBacktest(null);
    setBacktest(await api<Backtest>("POST", "/detections/test", { yaml: text, days }));
    setCheck({ step: "idle" });
  }));
  const save = () => run(() => call(async () => {
    const saved = detection
      ? await api<Detection>("PUT", detectionPath(detection.slug), { yaml: text })
      : await api<Detection>("POST", "/detections", { yaml: text });
    if (detection) {
      setNotice(`Saved as version ${saved.version}.`);
      reload();
    } else navigate(detectionPath(saved.slug), { replace: true });
  }));
  const toggle = () => run(() => call(async () => {
    if (!detection) return;
    await api<Detection>("PUT", `${detectionPath(detection.slug)}/enabled`, { enabled: !detection.enabled });
    reload();
  }));
  const remove = () => run(() => call(async () => {
    if (!detection || !window.confirm(`Delete “${detection.title}”? The findings it raised stay.`)) return;
    await api<void>("DELETE", detectionPath(detection.slug));
    navigate("/detections", { replace: true });
  }));

  return (
    <div>
      <p className="crumbs"><Link to="/detections">Detections</Link></p>
      <div className="titlebar">
        <h1 ref={heading} tabIndex={-1}>{detection ? detection.title : "New detection"}</h1>
        {detection && <DetectionState detection={detection} />}
      </div>
      {detection && (
        <p className="muted">
          <span className="mono">{detection.rule}</span> · version {detection.version} · {detection.findings} finding{detection.findings === 1 ? "" : "s"}
          {detection.last_finding && <> · last <Time at={detection.last_finding} /></>}
        </p>
      )}
      {detection?.problem && <p className="fail">{detection.problem}. Fix the pattern, save, then turn it on.</p>}
      {fromFiles && <p className="note">Managed in files: change its YAML file and run <code>deceptionfield detections sync</code>. You can still turn it on or off here.</p>}
      {!data.can_edit && <p className="note">Read only: the MSSP admin edits detections. You can still check and backtest changes.</p>}

      <div className="detection-layout">
        <div>
          <label htmlFor="detection-yaml">YAML</label>
          <div className={`code-editor${badLine ? " has-error" : ""}`}>
            <pre ref={gutter} className="gutter" aria-hidden="true">
              {Array.from({ length: lines }, (_, i) => (
                <span key={i} className={badLines.has(i + 1) ? "bad" : undefined}>{i + 1}{"\n"}</span>
              ))}
            </pre>
            <textarea
              id="detection-yaml" spellCheck={false} value={text} rows={22} wrap="off"
              aria-invalid={check.step === "invalid"} aria-describedby={check.step === "invalid" ? "detection-problem" : undefined}
              onChange={(e) => edit(e.target.value)} onScroll={syncGutter}
            />
          </div>
          {check.step === "invalid" && (
            <div id="detection-problem" ref={alertRef} tabIndex={-1} role="alert" className="fail">
              {(check.problem.problems?.length ?? 0) > 1 ? (
                <>
                  <p>{check.problem.problems!.length} problems:</p>
                  <ul>
                    {check.problem.problems!.map((p, i) => <li key={i}>{p.line ? `Line ${p.line}: ` : ""}{p.message}</li>)}
                  </ul>
                </>
              ) : (
                <p>{check.problem.line ? `Line ${check.problem.line}: ` : ""}{check.problem.detail}</p>
              )}
            </div>
          )}
          {check.step === "failed" && <div ref={alertRef} tabIndex={-1} role="alert" className="fail"><p>{check.message}</p></div>}
          {check.step === "valid" && (
            <p role="status" className="tone-ok">
              Valid: raises <span className="mono">{check.result.rule}</span> <SeverityBadge severity={check.result.severity} /> on{" "}
              {check.result.fields.join(", ")}.
            </p>
          )}
          {notice && <p role="status">{notice}</p>}
          <div className="actions">
            <button type="button" disabled={busy} onClick={validate}>Check</button>
            <span className="inline-field">
              <label htmlFor="backtest-days">Backtest over</label>
              <select id="backtest-days" value={days} disabled={busy} onChange={(e) => setDays(Number(e.target.value))}>
                {DAYS.map((d) => <option key={d} value={d}>last {d} days</option>)}
              </select>
              <button type="button" disabled={busy} onClick={test}>Run backtest</button>
            </span>
            {canSave && <button type="button" className="primary" disabled={busy} onClick={save}>{detection ? "Save new version" : "Create"}</button>}
            {detection && data.can_edit && (
              <button type="button" disabled={busy} onClick={toggle}>{detection.enabled ? "Turn off" : "Turn on"}</button>
            )}
            {detection && canSave && <button type="button" className="danger" disabled={busy} onClick={remove}>Delete</button>}
          </div>
          {backtest && <BacktestResult result={backtest} days={days} />}
        </div>
        <Reference data={data} />
      </div>
    </div>
  );
}

function BacktestResult({ result, days }: { result: Backtest; days: number }) {
  return (
    <section aria-labelledby="backtest-heading">
      <h2 id="backtest-heading">Backtest</h2>
      <p role="status">
        {result.scanned.toLocaleString()} observation{result.scanned === 1 ? "" : "s"} of the last {days} days read: {result.matched.toLocaleString()} matched,{" "}
        <strong>{result.fired.toLocaleString()} finding{result.fired === 1 ? "" : "s"}</strong> would have been raised. Nothing was stored.
        {!result.complete && " Only the newest observations were read: the window holds more, or the backtest ran out of time."}
      </p>
      {result.hits.length > 0 && (
        <Table label="Backtest findings">
          <thead>
            <tr><th>Seen</th><th>Client</th><th>Sensor</th><th>Source</th><th>Listener</th><th>What</th></tr>
          </thead>
          <tbody>
            {result.hits.map((hit) => (
              <tr key={hit.observation}>
                <td><Time at={hit.observed} /></td>
                <td>{hit.client}</td>
                <td className="mono small">{hit.sensor}</td>
                <td><Link className="mono" to={sourcePath(hit.peer)}>{hit.peer}</Link></td>
                <td className="mono small">{hit.listener}</td>
                <td className="mono small">{hit.action} · {hit.outcome}</td>
              </tr>
            ))}
          </tbody>
        </Table>
      )}
    </section>
  );
}

function Reference({ data }: { data: Detections }) {
  return (
    <aside className="detection-reference" aria-label="Fields and modifiers">
      <h2>Fields</h2>
      <dl>
        {data.fields.map((f) => (
          <div key={f.name}>
            <dt className="mono">{f.name}</dt>
            <dd>{f.about}</dd>
          </div>
        ))}
      </dl>
      <h2>Modifiers</h2>
      <p className="mono small">{data.modifiers.map((m) => `|${m}`).join("  ")}</p>
      <p className="muted small">
        A bare field compares for equality; a list of values means any of them. Text compares without regard to case. A regular expression
        may not repeat a group that repeats or alternates, and runs under a time budget.
      </p>
    </aside>
  );
}
