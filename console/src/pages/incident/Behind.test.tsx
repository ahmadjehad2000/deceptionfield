import { cleanup, render, screen, within } from "@testing-library/react";
import { afterEach, expect, test } from "vitest";
import type { Driver } from "../../api/types";
import { BehindPanel, BehindTag } from "./Behind";

afterEach(cleanup);

const agent: Driver = {
  verdict: "very-likely", text: "Very likely an AI agent",
  signs: [
    { kind: "understood", what: "Used on db (db-01) a password they read in shell (app-01), 9 s after they came to it", at: "2027-01-02T08:00:09Z" },
    { kind: "pace", what: "Read it and used it within 9 s", at: "2027-01-02T08:00:09Z" },
  ],
};

test("it says who is behind an incident, and every sign of it", () => {
  render(<BehindPanel driver={agent} />);
  const section = screen.getByRole("region", { name: "Who is behind it" });
  expect(within(section).getByText("Very likely an AI agent.")).toBeTruthy();
  expect(within(screen.getByRole("list", { name: "What says so" })).getAllByRole("listitem")).toHaveLength(2);
  expect(screen.getByText(/Cut the source off first/)).toBeTruthy();
  expect(screen.getByText(/not a proof/)).toBeTruthy();
});

test("a person or an agent is not called an agent", () => {
  render(<><BehindPanel driver={{ ...agent, verdict: "thinking", text: "A person or an AI agent: they understood what they read" }} /><BehindTag driver={{ ...agent, verdict: "thinking" }} /></>);
  expect(screen.queryByText(/Cut the source off/)).toBeNull();
  expect(screen.queryByText(/AI agent, likely/)).toBeNull();
});

test("without a sign there is nothing to read, also from an older manager", () => {
  const { container } = render(<><BehindPanel driver={{ verdict: "none", text: "No sign of an AI agent", signs: [] }} /><BehindPanel /><BehindTag /></>);
  expect(container.textContent).toBe("");
});
