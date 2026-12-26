import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, expect, test, vi } from "vitest";
import type { CaptureOut, Transcript } from "../../api/types";
import { json, stub } from "../../test/stub";
import { CapturePanel, decode, hexdump } from "./Capture";

const CAPTURE: CaptureOut = { id: 7, packets: 6, size: 512, backend: "npcap", sha256: "a".repeat(64),
  first: "2026-12-01T12:00:00Z", last: "2026-12-01T12:00:01Z", received: "2026-12-01T12:01:05Z" };
const TRANSCRIPT: Transcript = {
  streams: [{ protocol: "tcp", client: "203.0.113.7:50000", server: "10.20.4.9:445" }],
  turns: [{ stream: 0, side: "client", at: "2026-12-01T12:00:00.002Z", data: btoa("helloworld") },
    { stream: 0, side: "server", at: "2026-12-01T12:00:00.005Z", data: btoa("denied\u0000") }],
  gaps: 0, truncated: false, bytes: 17,
};

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

test("a dump shows offsets, hex and printable text", () => {
  expect(hexdump(decode(btoa("Hello\u0001")))).toBe(`0000  48 65 6c 6c 6f 01${" ".repeat(30)}  Hello.`);
  expect(hexdump(new Uint8Array(17)).split("\n")[1].startsWith("0010  00")).toBe(true);
});

test("an MSSP admin downloads the capture and reads its transcript", async () => {
  const calls = stub((c) => (c.path === "/findings/3/captures" ? json(200, [CAPTURE]) : c.path === "/captures/7/transcript" ? json(200, TRANSCRIPT) : c.path === "/captures/7" ? json(200, "pcapng") : undefined));
  render(<CapturePanel finding={3} admin />);
  expect(await screen.findByText(/6 packets/)).toBeTruthy();
  vi.stubGlobal("URL", Object.assign(URL, { createObjectURL: vi.fn(() => "blob:x"), revokeObjectURL: vi.fn() }));
  const saved = vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(() => {});
  fireEvent.click(screen.getByRole("button", { name: "Download pcapng" }));
  await waitFor(() => expect(saved).toHaveBeenCalled());
  expect((saved.mock.contexts[0] as HTMLAnchorElement).download).toBe("capture-7.pcapng");
  expect(screen.queryByRole("alert")).toBeNull();
  saved.mockRestore();
  fireEvent.click(screen.getByRole("button", { name: "Show transcript" }));
  expect(await screen.findByText("Attacker")).toBeTruthy();
  expect(screen.getByLabelText("Attacker bytes, turn 1").textContent).toContain("helloworld");
  expect(screen.getByLabelText("Decoy bytes, turn 2").textContent).toContain("denied.");
  expect(calls.some((c) => c.path === "/captures/7/transcript")).toBe(true);
});

test("anyone else sees only that a capture exists, and a finding without one shows nothing", async () => {
  stub((c) => (c.path === "/findings/3/captures" ? json(200, [CAPTURE]) : c.path === "/findings/4/captures" ? json(200, []) : undefined));
  render(<CapturePanel finding={3} admin={false} />);
  expect(await screen.findByText(/An MSSP admin can download it/)).toBeTruthy();
  expect(screen.queryByRole("button", { name: "Download pcapng" })).toBeNull();
  cleanup();
  const { container } = render(<CapturePanel finding={4} admin />);
  await new Promise((r) => setTimeout(r, 20));
  expect(container.innerHTML).toBe("");
});

test("a capture a second admin has to approve says so, on the transcript and on the download (C6)", async () => {
  const detail = "Another MSSP admin has to approve this first (request 12, Settings, Approvals). Then do it again within an hour";
  stub((c) => (c.path === "/findings/3/captures" ? json(200, [CAPTURE]) : c.path.startsWith("/captures/7") ? json(409, { detail, code: "approval_required", approval: 12 }) : undefined));
  render(<CapturePanel finding={3} admin />);
  fireEvent.click(await screen.findByRole("button", { name: "Show transcript" }));
  expect((await screen.findByRole("alert")).textContent).toBe(detail);
  fireEvent.click(screen.getByRole("button", { name: "Download pcapng" }));
  await waitFor(() => expect(screen.queryByRole("alert")).toBeNull()); // The old answer goes while the new one is asked for.
  expect((await screen.findByRole("alert")).textContent).toBe(detail);
});
