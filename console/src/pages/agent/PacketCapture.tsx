import type { SensorStatus } from "../../api/types";

/** Packet capture settings for one agent: filled in with packet capture itself. */
export function CaptureSettings(_props: { status: SensorStatus; reload: () => void }) {
  return null;
}

/** The packet capture setup for the agent's OS: filled in with packet capture itself. */
export function CaptureSetup({ status }: { status: SensorStatus }) {
  return <p className="muted">Nothing to set up for {status.agent?.os ?? "this agent"} yet.</p>;
}
