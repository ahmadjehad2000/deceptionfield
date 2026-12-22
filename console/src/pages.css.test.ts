import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { expect, test } from "vitest";

const read = (path: string) => readFileSync(join(__dirname, path), "utf8");
const strip = (css: string) => css.replace(/\/\*[\s\S]*?\*\//g, "");
/** The selectors of a stylesheet, those inside @media among them. */
const selectors = (css: string) => [...strip(css).matchAll(/([^{}]+)\{/g)].map((m) => m[1].trim()).filter((s) => s && !s.startsWith("@") && !/^\d+%$/.test(s)).flatMap((s) => s.split(/,(?![^(]*\))/)).map((s) => s.trim());
const classes = (text: string) => new Set([...text.matchAll(/\.([a-z][a-z0-9-]*)/g)].map((m) => m[1]));

// The dashboard is styled by styles.css alone. A rule here either names a page that is not it (.page, which Layout
// puts on every other one) or a class of its own: one that styles.css or the dashboard's parts use would reach it.
test("no rule for the other pages can reach the dashboard", () => {
  const free = selectors(read("pages.css")).filter((s) => !/^(main)?\.page[ .:[>]/.test(s) && !/^(header nav|\.account|\.top)\b/.test(s) && s !== "main.page");
  const taken = classes(strip(read("styles.css")));
  const dashboard = ["pages/Dashboard.tsx", ...readdirSync(join(__dirname, "pages/insights")).filter((f) => /\.tsx$/.test(f) && !/test/.test(f)).map((f) => `pages/insights/${f}`), "components/SourceChip.tsx", "components/Badge.tsx"].map(read).join("\n");
  expect(free.length).toBeGreaterThan(20);
  const reach = free.filter((s) => { const first = classes(s.split(/[ >+~]/)[0]); return first.size === 0 || [...first].every((c) => taken.has(c) || new RegExp(`className=[^>]*\\b${c}\\b`).test(dashboard)); });
  expect(reach).toEqual([]);
});

test("the classes a badge has for its kind mean nothing in the shared stylesheet", () => {
  const taken = classes(strip(read("styles.css")));
  for (const kind of ["is-state", "is-tag", "is-severity"]) expect(taken.has(kind)).toBe(false);
  expect(read("components/Badge.tsx")).toContain("badge is-${kind} ");
});
