import { spawn, type ChildProcess } from "node:child_process";
import { createInterface } from "node:readline";
import { join } from "node:path";
import { PYTHON, REPO, SUPPORT } from "./support/paths";

/**
 * Starts support/manager.py, which makes a throwaway database and a manager on a free port and prints one
 * JSON line {port, code, plan_port, agent}. The script tears everything down when its stdin closes, so closing it
 * here (or this process dying, which closes it too) removes the database and stops the manager even after a failed
 * test.
 */
export default async function globalSetup() {
  const child: ChildProcess = spawn(PYTHON[0], [...PYTHON.slice(1), join(SUPPORT, "manager.py"), "start"], {
    cwd: REPO,
    stdio: ["pipe", "pipe", "inherit"],
  });
  const exited = new Promise<number | null>((resolve) => child.once("exit", resolve));

  const first = await new Promise<string>((resolve, reject) => {
    const lines = createInterface({ input: child.stdout! });
    lines.once("line", resolve);
    child.once("error", reject);
    exited.then((code) => reject(new Error(`manager.py exited with ${code} before it was ready`)));
  });
  const { port, code, plan_port, agent } = JSON.parse(first) as { port: number; code: string; plan_port: number; agent: boolean };
  process.env.DF_E2E_PORT = String(port);
  process.env.DF_E2E_CODE = code;
  // The plan's listener port for an agent enrolled in this run, and whether the manager has an agent to download.
  process.env.DF_E2E_PLAN_PORT = String(plan_port);
  process.env.DF_E2E_AGENT = agent ? "1" : "";

  return async () => {
    child.stdin!.end();
    const timer = setTimeout(() => child.kill(), 30_000);
    await exited;
    clearTimeout(timer);
  };
}
