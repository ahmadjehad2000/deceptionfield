import { cleanup, render, screen } from "@testing-library/react";
import { afterEach, expect, test } from "vitest";
import type { SourceProfile } from "../api/types";
import { SourceChip } from "./SourceChip";

afterEach(cleanup);

const base: SourceProfile = {
  scope: "public", category: "hosting", country: "NL", country_name: "Netherlands", continent: "EU", region: "",
  city: "Amsterdam", lat: 52.4, lon: 4.9, asn: 64500, as_org: "Example Hosting", routed: true,
  feeds: [{ id: "cins", title: "CINS Army", category: "attacker" }, { id: "blocklist-de", title: "blocklist.de attackers", category: "attacker" }],
  ptr: "scan-7.example.net", ptr_confirmed: true, ptr_state: "done", enriched: "2026-12-20T10:00:00Z", attribution: "IP geolocation by DB-IP",
};

test("a public source says where, whose network and how many blocklists", () => {
  render(<SourceChip profile={base} detail />);
  expect(screen.getByTitle("Netherlands").textContent).toBe("NL");
  expect(screen.getByText("Amsterdam, Netherlands")).toBeTruthy();
  expect(screen.getByText("AS64500 Example Hosting")).toBeTruthy();
  expect(screen.getByText("Hosting or cloud")).toBeTruthy();
  expect(screen.getByText("On 2 blocklists").getAttribute("title")).toBe("CINS Army, blocklist.de attackers");
  expect(screen.getByText("scan-7.example.net").tagName).toBe("SPAN"); // A name the source chose: never a link.
});

test("compact form leaves out the city and the reverse name", () => {
  render(<SourceChip profile={{ ...base, feeds: [base.feeds[0]], category: "tor-exit" }} />);
  expect(screen.queryByText("Amsterdam, Netherlands")).toBeNull();
  expect(screen.queryByText("scan-7.example.net")).toBeNull();
  expect(screen.getByText("On CINS Army")).toBeTruthy();
  expect(screen.getByText("Tor exit")).toBeTruthy();
});

test("an internal address says only that", () => {
  render(<SourceChip profile={{ ...base, scope: "private", category: "internal", country: "", feeds: [] }} />);
  expect(screen.getByText("Internal address")).toBeTruthy();
  expect(screen.queryByText(/AS64500/)).toBeNull();
});

test("no profile, nothing", () => {
  const { container } = render(<SourceChip profile={null} />);
  expect(container.textContent).toBe("");
});
