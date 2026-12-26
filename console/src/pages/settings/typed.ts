/** What stands in a field for a list, a map, addresses or a certificate, exactly as it was typed. It is read when the
 * form is saved: read at every key, "acme, beta" lost its comma before the second name could be typed (C1). */
export class Typed {
  constructor(public text: string) {}
}

/** A new secret or certificate as typed, and what was stored there before (a reference; never the secret itself). */
export class TypedSecret {
  constructor(public text: string, public was: unknown) {}
}

export const readList = (text: string) => text.split(/[,\n]/).map((x) => x.trim()).filter(Boolean);
export const readAddresses = (text: string) => text.split(/[\s,]+/).filter(Boolean);

/** Lines of "key = value". A key may hold "=" itself (a provider's subject often ends in it): the line is cut at an
 * equals sign with spaces around it, and without one at the last. Throws a plain sentence for any other line. */
export function readMap(text: string): Record<string, string> {
  const out: Record<string, string> = {};
  for (const line of text.split("\n").map((l) => l.trim()).filter(Boolean)) {
    const spaced = line.indexOf(" = ");
    const at = spaced >= 0 ? spaced + 1 : line.lastIndexOf("=");
    const key = line.slice(0, Math.max(at, 0)).trim();
    const value = line.slice(at + 1).trim();
    if (at < 0 || !key || !value) throw new Error(`"${line}" is not "key = value". Write one per line.`);
    out[key] = value;
  }
  return out;
}

export const listText = (value: unknown) => (value instanceof Typed ? value.text : Array.isArray(value) ? value.join(", ") : "");
export const mapText = (value: unknown) =>
  value instanceof Typed ? value.text : Object.entries((value as Record<string, string> | undefined) ?? {}).map(([k, v]) => `${k} = ${v}`).join("\n");
