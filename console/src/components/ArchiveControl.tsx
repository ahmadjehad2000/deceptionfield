import { useEffect, useRef, useState } from "react";
import { api, ApiError } from "../api/client";
import type { Client } from "../api/types";
import { useSaving } from "../pages/setup/stepKit";

const words = (e: unknown, fallback: string) => (e instanceof ApiError && typeof e.detail === "string" ? e.detail : fallback);

export function ArchiveControl({ client, onChanged }: { client: Client; onChanged: () => void }) {
  const [asking, setAsking] = useState(false);
  const [error, setError] = useState("");
  const { busy, run } = useSaving();
  const verb = client.archived ? "Restore" : "Archive";
  const dialog = useRef<HTMLDivElement>(null);
  const trigger = useRef<HTMLButtonElement>(null);
  const alertRef = useRef<HTMLParagraphElement>(null);
  const returnFocus = useRef(false);
  useEffect(() => {
    if (asking) dialog.current?.querySelector<HTMLElement>("button")?.focus();
    else if (returnFocus.current) {
      returnFocus.current = false;
      (error ? alertRef.current : trigger.current)?.focus();
    }
  }, [asking, error]);

  async function confirm() {
    await run(async () => {
      try {
        await api("POST", `/clients/${encodeURIComponent(client.slug)}/${client.archived ? "unarchive" : "archive"}`);
        setAsking(false);
        setError("");
        onChanged();
      } catch (e) {
        returnFocus.current = true;
        setAsking(false);
        setError(words(e, `The client could not be ${client.archived ? "restored" : "archived"}.`));
      }
    });
  }

  return (
    <div>
      {error && <p ref={alertRef} tabIndex={-1} role="alert" className="fail">{error}</p>}
      {!asking && <button ref={trigger} className={client.archived ? undefined : "danger"} onClick={() => setAsking(true)}>{verb} client</button>}
      {asking && (
        <div role="alertdialog" aria-labelledby="archive-q" ref={dialog} className="confirm">
          <p id="archive-q">
            {client.archived
              ? `Restore ${client.name}? It returns to the client list.`
              : `Archive ${client.name}? It leaves the client list and its pending invitations are deleted. You can restore it later.`}
          </p>
          <button onClick={() => { returnFocus.current = true; setAsking(false); }}>Cancel</button> <button className={client.archived ? "primary" : "danger"} disabled={busy} onClick={confirm}>{verb}</button>
        </div>
      )}
    </div>
  );
}
