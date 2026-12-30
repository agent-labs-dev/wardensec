import { createRequire } from "node:module";

export interface PwPage {
  keyboard: { press(key: string): Promise<void> };
  addInitScript(script: string): Promise<void>;
  goto(url: string, o: { waitUntil: "load" }): Promise<unknown>;
  setDefaultTimeout(ms: number): void;
  on(event: "pageerror", cb: (error: Error) => void): void;
  fill(selector: string, text: string): Promise<void>;
  focus(selector: string): Promise<void>;
  setViewportSize(size: { width: number; height: number }): Promise<void>;
  click(selector: string): Promise<void>;
  evaluate<T>(script: string): Promise<T>;
  waitForFunction(fn: string, arg?: unknown, options?: { timeout?: number }): Promise<unknown>;
  waitForTimeout(ms: number): Promise<void>;
  route(
    url: string,
    h: (r: {
      request(): { method(): string; url(): string };
      fulfill(o: { status: number; headers: Record<string, string>; body: string | Buffer }): Promise<void>;
    }) => Promise<void>,
  ): Promise<void>;
}
export interface PwBrowser {
  newContext(o: {
    viewport: { width: number; height: number };
    colorScheme?: "light" | "dark";
    reducedMotion?: "reduce" | "no-preference";
  }): Promise<{
    newPage(): Promise<PwPage>;
    close(): Promise<void>;
  }>;
  close(): Promise<void>;
}
export interface PwModule {
  chromium: { launch(o?: { args?: string[] }): Promise<PwBrowser> };
}

function loadPlaywright(): PwModule | null {
  const require = createRequire(import.meta.url);
  try {
    return require("playwright-core") as PwModule;
  } catch {
    // try next path
  }
  try {
    return require("playwright") as PwModule;
  } catch {
    // try next path
  }
  try {
    return require("/opt/node-tools/node_modules/playwright") as PwModule;
  } catch {
    return null;
  }
}

export const PW = loadPlaywright();
