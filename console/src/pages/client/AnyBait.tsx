import { useState } from "react";
import { api } from "../../api/client";
import type { AnyBait as Status } from "../../api/types";
import { useLoad } from "../../useLoad";

/** Whether this client's decoys recognise the passwords planted at every client: a switch for the MSSP's admins. The
 *  server answers only the MSSP's own people, since it speaks of other clients. */
export function AnyBait({ slug, canSet }: { slug: string; canSet: boolean }) {
  const path = `/clients/${encodeURIComponent(slug)}/any-bait`;
  const { result, reload } = useLoad<Status>(path);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  if (result.state !== "ready" || typeof result.data?.on !== "boolean") return null;
  const s = result.data;
  async function set(on: boolean) {
    setBusy(true);
    setError("");
    try {
      await api<Status>("PUT", path, { on });
      reload();
    } catch {
      setError("The change was not saved.");
    } finally {
      setBusy(false);
    }
  }
  return (
    <section id="any-bait">
      <h2>Passwords planted at other clients</h2>
      {canSet ? (
        <label className="check">
          <input type="checkbox" checked={s.on} disabled={busy} onChange={(e) => void set(e.target.checked)} />
          Recognise passwords planted at any client
        </label>
      ) : (
        <p>{s.on ? "Its decoys recognise the passwords planted at any client." : "Its decoys recognise only its own planted passwords."}</p>
      )}
      <p className="small muted">
        For a decoy on the internet, or a client that only holds decoys. A stolen password used here opens an incident here and one at the client it was stolen from. Neither sees the other's name; you see both.
        {s.on && s.passwords !== null && ` ${s.passwords.toLocaleString("en")} planted ${s.passwords === 1 ? "password is" : "passwords are"} known.`}
      </p>
      {!s.complete && (
        <p className="note">Over {s.limit.toLocaleString("en")} passwords are planted with the same user name. A sign-in that hides its password (SMB, RDP, MySQL) is compared with the first {s.limit.toLocaleString("en")} only: use different user names for different clients.</p>
      )}
      {error && <p role="alert" className="fail">{error}</p>}
    </section>
  );
}
