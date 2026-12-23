import { AsyncLocalStorage } from "node:async_hooks";
import type { WindowClosure, WindowPort } from "./deploy-window.js";

export interface SetupWindowSession {
  readonly deadline: number;
  readonly stepMs: number;
  /** During uninstall the service that would otherwise close a settled window can already be gone. */
  readonly closeSettled?: true;
  readonly closure?: WindowClosure;
  now(): number;
  owed(message: string): void;
  settling?(until: number): void;
}

export const setupWindowSession = new AsyncLocalStorage<SetupWindowSession>();

/** One report per settle: a port's own printer wins, as calling both would print the same wait twice. */
export function announceWindowSettling(port: Pick<WindowPort, "settling">, until: number): void {
  if (port.settling) port.settling(until);
  else setupWindowSession.getStore()?.settling?.(until);
}
