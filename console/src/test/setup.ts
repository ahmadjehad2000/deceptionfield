import { afterEach } from "vitest";
import { resetLoginRedirect } from "../api/client";

afterEach(() => resetLoginRedirect());
