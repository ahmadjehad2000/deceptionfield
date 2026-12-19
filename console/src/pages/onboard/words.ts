import { ApiError } from "../../api/client";

/** The API's message in words: a string detail as is, a validation list as its first message. */
export function apiMessage(error: unknown, fallback: string): string {
  if (!(error instanceof ApiError)) return fallback;
  const detail = error.detail;
  if (typeof detail === "string") return detail;
  if (Array.isArray(detail)) {
    const first = detail.find((d) => d && typeof d === "object" && typeof (d as { msg?: unknown }).msg === "string") as { msg: string } | undefined;
    if (first) return first.msg.replace(/^Value error, /, "");
  }
  return fallback;
}

export const SLUG_PATTERN = /^[a-z][a-z0-9-]{0,49}$/;

/** Lowercase, runs of other characters become one hyphen, trimmed, starts with a letter, at most 50. */
export function deriveSlug(name: string): string {
  return name
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^[^a-z]+/, "")
    .slice(0, 50)
    .replace(/-+$/, "");
}
