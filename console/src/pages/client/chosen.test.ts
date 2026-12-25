import { readFileSync } from "node:fs";
import { expect, test } from "vitest";
import { chosen, madeUp } from "./chosen";

const SAMPLES = JSON.parse(readFileSync("../tests/chosen_passwords.json", "utf-8")) as { chosen: string[]; made: string[] };

test("the console says of a password what the manager says", () => {
  expect(SAMPLES.chosen.filter((p) => !chosen(p))).toEqual([]);
  expect(SAMPLES.made.filter((p) => chosen(p))).toEqual([]);
});

test("one it makes up is never one it would warn of", () => {
  const made = new Set(Array.from({ length: 200 }, madeUp));
  expect(made.size).toBe(200);
  for (const p of made) expect(chosen(p) || p.length).toBe(18);
});
