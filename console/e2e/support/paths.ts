import { fileURLToPath } from "node:url";

export const SUPPORT = fileURLToPath(new URL(".", import.meta.url));
export const REPO = fileURLToPath(new URL("../../../", import.meta.url));
// DF_E2E_PYTHON points at an interpreter that has the project installed; otherwise uv provides one.
export const PYTHON: string[] = process.env.DF_E2E_PYTHON ? [process.env.DF_E2E_PYTHON] : ["uv", "run", "--no-sync", "python"];
