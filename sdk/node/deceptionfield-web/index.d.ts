import type { IncomingMessage, ServerResponse } from "node:http";

export interface TrapOptions {
  url: string;
  key: string;
  routes?: string[];
  /** "name=value" */
  cookie?: string;
  field?: string;
  /** Take the client's address from X-Forwarded-For: only behind a proxy that sets it. */
  trustForwarded?: boolean;
  /** Replaces the HTTP POST (tests). */
  send?: (url: string, headers: Record<string, string>, body: string) => void;
}

export function trap(options?: TrapOptions): (req: IncomingMessage & { body?: unknown; originalUrl?: string }, res: ServerResponse, next: () => void) => void;
export function fromEnv(env?: Record<string, string | undefined>): TrapOptions | null;
export function fieldHtml(name: string): string;
