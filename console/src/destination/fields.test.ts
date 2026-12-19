import { expect, test } from "vitest";
import type { Draft } from "./editor";
import { draftOf, problems, toOptions } from "./fields";

const base: Draft = { previous: 0, name: "tickets", profile: "p", type: "autotask", enabled: true, min_severity: "high", events: ["resolved", "opened"], clients: " acme, beta ", values: {} };

test("options carry only the type's fields, typed as the server expects, and round-trip through a draft", () => {
  const draft: Draft = { ...base, values: { queue_id: " 8 ", company_id: "0", priority: "2", close_status: "5", reopen_status: "1", close_on_resolve: false, to: "stale@example.com" } };
  expect(problems(draft)).toEqual([]);
  const options = toOptions(draft);
  expect(options).toEqual({
    filter: { min_severity: "high", events: ["opened", "resolved"], clients: ["acme", "beta"] },
    queue_id: 8, company_id: 0, priority: 2, close_status: 5, reopen_status: 1, close_on_resolve: false,
  });
  expect(toOptions(draftOf({ id: 3, scope: "org", client: null, name: "tickets", type: "autotask", profile: "p", options, enabled: true, actor: "a", created: "", last_probe: null }))).toEqual(options);

  // An empty optional field is left out; a list is split; a blank or non-numeric required field is named, not sent as 0.
  expect(toOptions({ ...base, type: "splunk_hec", values: { index: " ", sourcetype: "df" } })).not.toHaveProperty("index");
  expect(toOptions({ ...base, type: "email", values: { to: "a@example.com, b@example.com" } }).to).toEqual(["a@example.com", "b@example.com"]);
  expect(problems({ ...draft, values: { ...draft.values, queue_id: "", priority: "p1" } })).toEqual(["Queue ID is required.", "Priority ID is a whole number."]);
});
