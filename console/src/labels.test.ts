import { expect, test } from "vitest";
import { capability, destinationType, hasAddress, siteName, sourceOf } from "./labels";

test("a site is shown without its client's prefix, and left alone when it has none", () => {
  expect(siteName("acme-dental-hq", "acme-dental")).toBe("hq");
  expect(siteName("acme-dental-depot-north", "acme-dental")).toBe("depot-north");
  expect(siteName("hq", "acme-dental")).toBe("hq");
  expect(siteName("acme-dental-", "acme-dental")).toBe("acme-dental-"); // Nothing would be left.
  expect(siteName("acme-dental-hq", "")).toBe("acme-dental-hq");
});

test("ids the server sends are shown in words; one this console does not know is shown as sent", () => {
  expect(destinationType("pagerduty")).toBe("PagerDuty");
  expect(destinationType("splunk_hec")).toBe("Splunk HEC");
  expect(destinationType("carrier-pigeon")).toBe("carrier-pigeon");
  expect(capability("file-decoy")).toBe("Decoy files");
  expect(capability("net")).toBe("net");
});

test("a cloud log that names no address shows its account, not 0.0.0.0", () => {
  const at = (source: string, source_user = "", source_kind: "peer" | "host" = "peer") => ({ source, source_user, source_kind });
  expect(sourceOf(at("0.0.0.0", "svc-build@acme.test"))).toBe("svc-build@acme.test (no address in the log)");
  expect(sourceOf(at("0.0.0.0"))).toBe("No address in the log");
  expect(sourceOf(at("ws-7", "pat", "host"))).toBe("ws-7 (pat)");
  expect([hasAddress(at("0.0.0.0", "a")), hasAddress(at("ws-7", "pat", "host")), hasAddress(at("203.0.113.9"))]).toEqual([false, false, true]);
});
