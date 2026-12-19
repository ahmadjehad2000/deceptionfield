import { expect, test } from "vitest";
import { capability, destinationType, siteName } from "./labels";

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
