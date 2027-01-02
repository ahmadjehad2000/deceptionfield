import type { Driver, DriverSign } from "../../api/types";
import { Time } from "../../time";

const KIND: Record<DriverSign["kind"], string> = {
  understood: "Understood it", pace: "Pace", name: "Known name", weak: "Weak sign",
};

/** A short word for a list, where an AI agent is likely behind an incident; nothing otherwise. */
export function BehindTag({ driver }: { driver?: Driver }) {
  if (driver?.verdict !== "likely" && driver?.verdict !== "very-likely") return null;
  return <span className="tag behind" title={driver.text}>{driver.verdict === "very-likely" ? "AI agent, very likely" : "AI agent, likely"}</span>;
}

/** Whether an AI agent is behind the incident, and every sign that says so. Nothing before there is a sign. */
export function BehindPanel({ driver }: { driver?: Driver }) {
  if (!driver || driver.signs.length === 0) return null;
  const strong = driver.verdict === "likely" || driver.verdict === "very-likely";
  return (
    <section aria-labelledby="behind-it">
      <h2 id="behind-it">Who is behind it</h2>
      <p><strong>{driver.text}.</strong> {strong
        ? "Such an attack goes on within minutes. Cut the source off first, and look into it afterwards."
        : driver.verdict === "thinking" ? "A scanner does not use what it reads." : "These signs alone do not tell."}</p>
      <ol className="behind-signs" aria-label="What says so">
        {driver.signs.map((s) => (
          <li key={`${s.kind}/${s.what}`}><span className="tag">{KIND[s.kind]}</span> <span>{s.what}</span> <span className="muted"><Time at={s.at} /></span></li>
        ))}
      </ol>
      <p className="small muted">This is a help, not a proof: a person with scripts can look the same. Somebody you hired to test you can, too.</p>
    </section>
  );
}
