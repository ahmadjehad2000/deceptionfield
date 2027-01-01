import type { SensorStatus } from "../../api/types";

/** Bytes as people read them: 1.4 GB. */
export function bytes(n: number | null | undefined): string {
  if (n === null || n === undefined) return "Unknown";
  const units = ["bytes", "KB", "MB", "GB", "TB"];
  let value = n;
  let unit = 0;
  while (value >= 1024 && unit < units.length - 1) {
    value /= 1024;
    unit++;
  }
  return unit === 0 ? `${value} bytes` : `${value.toFixed(1)} ${units[unit]}`;
}

/** A duration in seconds as its two largest parts: 3 d 4 h, 12 min. */
export function uptime(seconds: number): string {
  const parts: [number, string][] = [[86400, "d"], [3600, "h"], [60, "min"], [1, "s"]];
  const out: string[] = [];
  let left = seconds;
  for (const [size, label] of parts) {
    const n = Math.floor(left / size);
    if (n > 0 || (label === "s" && out.length === 0)) out.push(`${n} ${label}`);
    left -= n * size;
    if (out.length === 2) break;
  }
  return out.join(" ");
}

export function skew(seconds: number | null): string {
  if (seconds === null) return "Unknown";
  if (Math.abs(seconds) < 5) return "In step";
  const amount = Math.abs(seconds) >= 120 ? `${Math.round(Math.abs(seconds) / 60)} min` : `${Math.abs(seconds)} s`;
  return `${amount} ${seconds > 0 ? "ahead" : "behind"}`;
}

/** What a machine's owner forbids its manager (limits in agent.json), in words. */
export function forbidden(limits: NonNullable<SensorStatus["limits"]>): string[] {
  const out: string[] = [];
  if (limits.ports) out.push(limits.ports.length ? `decoys on ports other than ${limits.ports.join(", ")}` : "decoys on any port");
  if (!limits.packet_capture) out.push("packet capture");
  if (!limits.passwords) out.push("keeping the text of passwords, sessions and files");
  if (!limits.web_content) out.push("web pages written by the manager");
  return out.map((text, n) => (n ? text : text[0].toUpperCase() + text.slice(1)));
}
