import { beforeEach, expect, test } from "vitest";
import { applyBranding } from "./brand";

const base = { display_name: null, primary: null, accent: null, logo: null };
let root: HTMLElement;
beforeEach(() => {
  root = document.createElement("div");
});

test("valid hex colours are applied", () => {
  applyBranding({ ...base, primary: "#112233", accent: "#AABBCC" }, root);
  expect(root.style.getPropertyValue("--rf-accent")).toBe("#AABBCC");
  expect(root.style.getPropertyValue("--rf-brand-primary")).toBe("#112233");
});

test.each(["red", "#12345", "url(x)", "javascript:alert(1)", "#12345g", "#1234567"])("%s is ignored", (bad) => {
  applyBranding({ ...base, primary: bad, accent: bad }, root);
  expect(root.style.getPropertyValue("--rf-accent")).toBe("");
  expect(root.style.getPropertyValue("--rf-brand-primary")).toBe("");
});

test("display name stays plain text and sets the title", () => {
  const name = "<img src=x onerror=alert(1)>";
  const out = applyBranding({ ...base, display_name: name }, root);
  expect(out.displayName).toBe(name);
  expect(document.title).toBe(name);
});

test("logo is returned unchanged", () => {
  const logo = "data:image/png;base64,AAAA";
  expect(applyBranding({ ...base, logo }, root).logo).toBe(logo);
});

test("missing display name falls back", () => {
  expect(applyBranding(base, root).displayName).toBe("deceptionfield");
});

test("a logo that is not a PNG data URL is dropped", () => {
  for (const logo of ["https://evil.example/x.png", "javascript:alert(1)", "data:image/svg+xml;base64,AAAA"]) {
    expect(applyBranding({ ...base, logo }, root).logo).toBeNull();
  }
});

test("accent leaves hover and pressed tokens alone", () => {
  applyBranding({ ...base, accent: "#AABBCC" }, root);
  expect(root.style.getPropertyValue("--rf-accent-hover")).toBe("");
});
