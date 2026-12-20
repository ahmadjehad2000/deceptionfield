import { Link } from "react-router-dom";
import { useLoad } from "../../useLoad";

type Item = { id: string; label: string; done: boolean; link: string };

/** "Finish setting up": what a client still lacks after onboarding, each with the page that finishes it. Hidden
 * once everything is done, and for anyone who cannot act on it. */
export function Checklist({ slug, canAct }: { slug: string; canAct: boolean }) {
  const { result } = useLoad<{ items: Item[]; done: boolean }>(canAct ? `/clients/${encodeURIComponent(slug)}/checklist` : null);
  if (result.state !== "ready" || !Array.isArray(result.data?.items) || result.data.done) return null;
  const left = result.data.items.filter((i) => !i.done).length;
  return (
    <section aria-labelledby="checklist-head" className="panel">
      <h2 id="checklist-head">Finish setting up</h2>
      <p className="muted">{left} of {result.data.items.length} left. Each one makes an intrusion more likely to be seen.</p>
      <ul className="checklist">
        {result.data.items.map((i) => (
          <li key={i.id} className={i.done ? "tone-ok" : undefined}>
            {i.done ? <>✓ {i.label}</> : <Link to={i.link}>{i.label}</Link>}
          </li>
        ))}
      </ul>
    </section>
  );
}
