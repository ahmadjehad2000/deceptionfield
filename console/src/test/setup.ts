import { afterEach } from "vitest";
import { resetLoginRedirect } from "../api/client";
import { forgetLists } from "../pages/incidents/useIncidentList";

afterEach(() => {
  resetLoginRedirect();
  forgetLists();
});
