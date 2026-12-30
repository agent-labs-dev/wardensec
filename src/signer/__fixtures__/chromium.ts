import { createRequire } from "node:module";

// Test-only: the signer's pages in a real browser, for what a fake DOM cannot say (where a box lands on the screen).
// Playwright comes from the working tree or the box; with neither the browser tests skip.

export interface Tab {
  setViewportSize(size: { width: number; height: number }): Promise<void>;
  goto(url: string, o: { waitUntil: "load" }): Promise<unknown>;
  evaluate<T>(script: string): Promise<T>;
  fill(selector: string, text: string): Promise<void>;
  addInitScript(o: { content: string }): Promise<unknown>;
  screenshot(o: { path: string; fullPage?: boolean }): Promise<unknown>;
  on(event: "pageerror", cb: (error: Error) => void): void;
  route(
    url: string,
    h: (r: { fulfill(o: { status: number; headers: Record<string, string>; body: string }): Promise<void> }) => unknown,
  ): Promise<void>;
  close(): Promise<void>;
}
export interface Browser {
  newPage(o: { colorScheme: "dark" | "light"; reducedMotion: "reduce" }): Promise<Tab>;
  close(): Promise<void>;
}
interface Playwright {
  readonly chromium: { launch(o: { args: string[]; executablePath?: string }): Promise<Browser> };
}

// Looked for from the working tree, from the driver CI installs (WD_PLAYWRIGHT) and from the box's own tools.
const FROM = [import.meta.url, process.env.WD_PLAYWRIGHT, "/opt/node-tools/node_modules/playwright"].flatMap((at) =>
  at === undefined || at === "" ? [] : [at.startsWith("file:") ? at : `${at}/package.json`],
);

function load(): Playwright | null {
  for (const at of FROM) {
    const require = createRequire(at);
    try {
      return require("playwright-core") as Playwright;
    } catch {
      // Not here under this name: try the other.
    }
    try {
      return require("playwright") as Playwright;
    } catch {
      // Not here: try the next place.
    }
  }
  return null;
}

export const PLAYWRIGHT = load();

export function launch(playwright: Playwright): Promise<Browser> {
  const { WD_CHROME } = process.env;
  return playwright.chromium.launch({
    ...(WD_CHROME === undefined || WD_CHROME === "" ? {} : { executablePath: WD_CHROME }),
    args: ["--no-sandbox", "--disable-dev-shm-usage", "--font-render-hinting=none"],
  });
}
