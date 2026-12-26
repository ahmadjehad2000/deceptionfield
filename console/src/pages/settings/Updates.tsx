import { useEffect, useRef, useState } from "react";
import { useLocation } from "react-router-dom";
import { api, ApiError } from "../../api/client";
import { CopyBox } from "../../components/CopyBox";
import { useSession } from "../../session";
import { Time } from "../../time";
import { useLoad } from "../../useLoad";

export type UpdatesView = {
  current: string; build?: string; known: boolean; enabled: boolean; available: string | null; latest: string | null; published: string | null;
  notes: string | null; checked: string | null; error: string; waiting: boolean;
};

/** The upgrade as the documentation has it (docs/backups.md, "Upgrade"), for the folder deceptionfield is installed in.
 * The installer brings the deploy files: without them the image is new and compose.yaml and backup.sh are old, and a
 * backup certificate changes nothing (C5). Recreated by force: Compose leaves a container alone whose file changed
 * only inside. */
export const steps = (version: string) => [
  "docker compose run --rm backup now",
  `curl -fsSL -o install.sh https://raw.githubusercontent.com/ahmadjehad2000/deceptionfield/v${version}/install.sh`,
  'DF_HOME="$PWD" DF_UPDATE_FILES=1 sh install.sh',
  `sed -i 's/^DF_VERSION=.*/DF_VERSION=${version}/' .env`,
  "docker compose pull",
  "docker compose run --rm manager --config /config/manager.toml migrate",
  "docker compose up -d --force-recreate",
].join("\n");

/** Settings, Health and backups: what runs, whether a newer release is out, and how to get it. */
export function Updates() {
  const { me, prefer } = useSession();
  const { result, reload } = useLoad<UpdatesView>("/settings/updates");
  const { hash } = useLocation();
  const heading = useRef<HTMLHeadingElement>(null);
  const [error, setError] = useState("");
  const data = result.state === "ready" ? result.data : null;
  const waiting = data?.waiting ?? false;
  useEffect(() => {
    if (hash === "#updates" && data) heading.current?.focus();
    // Once, when the version in the header led here.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [hash, data === null]);
  useEffect(() => {
    if (!waiting) return;
    const timer = setInterval(reload, 5000);
    return () => clearInterval(timer);
  }, [waiting, reload]);
  async function doing(work: () => Promise<unknown>) {
    setError("");
    try {
      await work();
    } catch (e) {
      setError(e instanceof ApiError && typeof e.detail === "string" ? e.detail : "That did not work. Try again.");
    }
  }
  if (!data) return result.state === "error" ? <p role="alert" className="fail">Updates could not be loaded.</p> : null;
  const running = data.build ? `${data.current} (build ${data.build})` : data.current;
  const hidden = data.available !== null && me?.preferences?.hide_update === data.available;
  return (
    <section aria-labelledby="updates" className="settings-section">
      <h2 id="updates" ref={heading} tabIndex={-1}>Updates</h2>
      {data.available ? (
        <div className="strip update">
          <div>
            <h3>{data.available} is out</h3>
            <p className="muted">You run {running}.{data.published && <> Released <Time at={data.published} />.</>} {data.notes && <a href={data.notes} target="_blank" rel="noopener noreferrer">What is new<span className="sr"> (opens GitHub)</span></a>}</p>
          </div>
          {hidden
            ? <button type="button" onClick={() => void doing(() => prefer({ hide_update: "" }))}>Show in the header again</button>
            : <button type="button" onClick={() => void doing(() => prefer({ hide_update: data.available! }))}>Hide until the next version</button>}
          <div className="update-steps">
            <CopyBox label="Read what is new, then run this in the folder deceptionfield is installed in" value={steps(data.available)} rows={7} />
            <p className="muted">It takes a backup first. The installer changes nothing but the files it brought (<code>compose.yaml</code>, <code>backup.sh</code>, the entry point&apos;s): it puts this release&apos;s in place and keeps yours as <code>FILE.old-DATE</code>. If you edited one of them, move your changes into <code>compose.override.yaml</code> first, which no upgrade touches. Agents update themselves once the manager runs the new version. The console cannot do this for you: it would need control of Docker, and so would whoever got into the console.</p>
          </div>
        </div>
      ) : (
        <p>{!data.known ? <>This is a development build ({data.current}); it is not compared with releases.</>
          : !data.enabled ? <>You run {running}. Looking for new versions is off, under <strong>Look for new versions</strong> below.</>
          : data.checked ? <span className="tone-ok">You run {running}, the newest version.</span>
          : <>You run {running}.</>}</p>
      )}
      {data.enabled && (
        <p className="muted small update-checked">
          <span role="status">{waiting ? "Looking now; this takes up to a minute." : data.checked ? <>Last looked: <Time at={data.checked} />.</> : "Not looked yet."}{!waiting && data.error && <> The last try failed: {data.error}. It tries again by itself.</>}</span>{" "}
          {!waiting && <button type="button" className="link-button" onClick={() => void doing(async () => { await api("POST", "/settings/updates/check"); reload(); })}>Look now</button>}
        </p>
      )}
      {error && <p role="alert" className="fail">{error}</p>}
    </section>
  );
}
