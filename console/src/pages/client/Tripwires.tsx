import { useState } from "react";
import { Link } from "react-router-dom";
import { api, ApiError } from "../../api/client";
import type { AdKit, Canary, Connector } from "../../api/types";
import { CopyBox } from "../../components/CopyBox";
import type { Loaded } from "../../useLoad";
import { StateBadge } from "../../components/Badge";
import { Table } from "../../components/Table";
import { CONNECTOR_LABEL, CONNECTOR_TONE, CONNECTOR_TYPE } from "../../labels";
import { useSession } from "../../session";
import { Time } from "../../time";

/** Hand `text` to the browser as a file called `filename`. */
function save(filename: string, text: string) {
  const url = URL.createObjectURL(new Blob([text], { type: "text/plain" }));
  const link = document.createElement("a");
  link.href = url;
  link.download = filename;
  document.body.appendChild(link);
  link.click();
  link.remove();
  URL.revokeObjectURL(url);
}

/** What to plant for a log kind: the server's ready text, under its bait warning when the text holds a secret. */
export function Plant({ token, focusOnMount = false }: { token: Canary; focusOnMount?: boolean }) {
  const text = token.lure.plant;
  if (!text) return null;
  return (
    <>
      {token.lure.note && <p className="note">{token.lure.note}</p>}
      {token.warning && <p className="note">{token.warning}</p>}
      <CopyBox label={`Plant this for ${token.label}`} value={text} rows={Math.min(18, text.trimEnd().split("\n").length)} focusOnMount={focusOnMount} />
    </>
  );
}

/** A file token: how to plant it, and its file to download (built by the server with the token's address), or for
 *  an email token the address to plant. */
export function FileToken({ token, focusOnMount = false }: { token: Canary; focusOnMount?: boolean }) {
  if (!token.lure.how) return null;
  return (
    <>
      <p>{token.lure.how}</p>
      {token.lure.file ? (
        <p className="actions">
          <a className="button primary" href={`/api/v1/canaries/${token.id}/file`} download={token.lure.file} aria-label={`Download ${token.lure.file} for ${token.label}`}>Download {token.lure.file}</a>
        </p>
      ) : token.trigger ? (
        <CopyBox label={`Plant this address for ${token.label}`} value={token.trigger} rows={1} focusOnMount={focusOnMount} />
      ) : null}
    </>
  );
}

type KitState = { step: "idle" } | { step: "loading" } | { step: "got"; events: number[] } | { step: "failed"; message: string };

/** The two scripts of an AD account token. Each button asks the kit route again, so the SPN typed is the SPN used. */
export function AdKitDownloads({ token }: { token: Canary }) {
  const [spn, setSpn] = useState("");
  const [state, setState] = useState<KitState>({ step: "idle" });
  const id = `canary-spn-${token.id}`;

  async function download(which: "account" | "forwarder") {
    if (state.step === "loading") return;
    setState({ step: "loading" });
    const query = spn.trim() ? `?spn=${encodeURIComponent(spn.trim())}` : "";
    try {
      const kit = await api<AdKit>("GET", `/canaries/${token.id}/kit${query}`);
      save(kit[which].filename, kit[which].script);
      setState({ step: "got", events: kit.events });
    } catch (err) {
      setState({ step: "failed", message: err instanceof ApiError && typeof err.detail === "string" ? err.detail : "The scripts could not be fetched." });
    }
  }

  return (
    <div className="panel">
      <div className="field">
        <label htmlFor={id}>Service principal name (optional)</label>
        <input id={id} value={spn} placeholder="MSSQLSvc/sql-archive01:1433" spellCheck={false} onChange={(e) => setSpn(e.target.value)} />
      </div>
      <p className="muted">Run the account script once as a domain administrator. Run the forwarder script on every domain controller; it holds this token's signing key, so store it as you would the key.</p>
      <div className="actions">
      <button type="button" aria-disabled={state.step === "loading"} onClick={() => download("account")}>Download account script</button>
      <button type="button" aria-disabled={state.step === "loading"} onClick={() => download("forwarder")}>Download forwarder script</button>
      </div>
      {state.step === "got" && <p className="muted">The forwarder posts Security events {state.events.join(", ")}. The domain controllers must audit them.</p>}
      {state.step === "failed" && <p role="alert" className="fail">{state.message}</p>}
    </div>
  );
}

/** The client's cloud connectors and how their last poll went. Absent for a role the server refuses. */
export function ConnectorsSection({ result }: { result: Loaded<Connector[]> }) {
  const { me } = useSession();
  if (result.state === "loading") return null;
  if (result.state === "error" && (result.status === 403 || result.status === 404)) return null;
  return (
    <section id="cloud-connectors">
      <h2>Cloud connectors</h2>
      {result.state === "error" ? (
        <p role="alert" className="fail">Cloud connectors could not be loaded.</p>
      ) : result.data.length ? (
        <Table label="Cloud connectors">
          <thead>
            <tr><th>Connector</th><th>Provider</th><th>State</th><th>Reason</th><th>Last checked</th></tr>
          </thead>
          <tbody>
            {result.data.map((c) => (
              <tr key={c.name} className={c.state === "failing" ? "attention" : undefined}>
                <td>{c.name}</td>
                <td>{CONNECTOR_TYPE[c.type]}</td>
                <td><StateBadge state={c.state} labels={CONNECTOR_LABEL} tones={CONNECTOR_TONE} /></td>
                <td>{c.state === "failing" && c.reason ? c.reason : <span className="muted">—</span>}</td>
                <td className="fit">{c.checked ? <Time at={c.checked} /> : <span className="muted">Not yet</span>}</td>
              </tr>
            ))}
          </tbody>
        </Table>
      ) : (
        <p className="muted">
          No cloud connectors for this client. A connector reads a provider's log for uses of cloud and Entra tokens.{" "}
          {me?.org_role === "mssp_admin" ? <>Add one under <Link to="/settings?tab=cloud">Settings, Cloud connectors</Link>, not in manager.toml: one block there switches off every connector set in Settings.</> : "An administrator of the organization adds it."}
        </p>
      )}
    </section>
  );
}
