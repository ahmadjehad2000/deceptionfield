import { cleanup, render, screen } from "@testing-library/react";
import { afterEach, expect, test } from "vitest";
import type { Canary } from "../../api/types";
import { FileToken } from "./Tripwires";

const BASE: Canary = { id: 9, site: "hq", kind: "word_doc", label: "HR share", response: "", state: "active", trigger: "https://m.example/c/abc", match: "", lure: { how: "Plant the document.", file: "Salary review 2026.docx" }, created: "2030-01-01T00:00:00Z", disabled_at: null, hits: 0, last_hit: null, recent: [] };

afterEach(cleanup);

test("a file token offers its file, built by the server, and says how to plant it", () => {
  render(<FileToken token={BASE} />);
  const link = screen.getByRole("link", { name: "Download Salary review 2026.docx for HR share" });
  expect([link.getAttribute("href"), link.getAttribute("download")]).toEqual(["/api/v1/canaries/9/file", "Salary review 2026.docx"]);
  expect(screen.getByText("Plant the document.")).toBeTruthy();
});

test("an email token has no file: its address is what to plant", () => {
  render(<FileToken token={{ ...BASE, kind: "email", trigger: "abc@t.example.net", lure: { how: "Plant the address." } }} />);
  expect(screen.queryByRole("link")).toBeNull();
  expect((screen.getByLabelText("Plant this address for HR share") as HTMLTextAreaElement).value).toBe("abc@t.example.net");
});
