import { createRequire } from "node:module";
import { join } from "node:path";
import { expect, it } from "vitest";
import { makeTempDir } from "../testing/__fixtures__/temp.js";
import { fixture, manifest, paged, release } from "./__fixtures__/snapshot.js";
import { publishTrialSnapshot } from "./files.js";
import { openTrialViewer } from "./serve.js";

interface Page {
  goto(url: string): Promise<unknown>;
  waitForURL(pattern: RegExp): Promise<void>;
  on(event: "console", listener: (message: { type(): string; text(): string }) => void): void;
  on(event: "pageerror", listener: (error: Error) => void): void;
  on(event: "request", listener: (request: { url(): string }) => void): void;
  evaluate<T>(script: string): Promise<T>;
  click(selector: string): Promise<void>;
  waitForSelector(selector: string): Promise<unknown>;
}
interface Browser {
  newPage(options: { viewport: { width: number; height: number }; colorScheme: string }): Promise<Page>;
  close(): Promise<void>;
}
interface BrowserRuntime {
  chromium: { launch(options: { executablePath?: string }): Promise<Browser> };
}
function browserRuntime(): BrowserRuntime | null {
  const driver = process.env.WD_PLAYWRIGHT;
  const require = createRequire(driver ? join(driver, "package.json") : import.meta.url);
  try {
    return require("playwright-core");
  } catch {
    try {
      return require("playwright");
    } catch {
      return null;
    }
  }
}

const runtime = browserRuntime();
it.skipIf(!runtime && process.env.WD_BROWSER_REQUIRED !== "1")(
  "shows full listener advice and finishes in Chromium at phone, tablet and desktop widths",
  async () => {
    if (!runtime) throw new Error("Playwright is required");
    const browser = await runtime.chromium.launch({ executablePath: process.env.WD_CHROME });
    try {
      const { report, evidence } = fixture();
      const policy = "ELBSecurityPolicy-TLS13-1-2-2021-06";
      for (const colorScheme of ["dark", "light"]) {
        for (const [width, height] of [
          [1440, 900],
          [1024, 768],
          [390, 844],
        ] as const) {
          const page = await browser.newPage({ colorScheme, viewport: { width, height } });
          const errors: string[] = [];
          page.on("console", (message) => {
            if (message.type() === "error") errors.push(message.text());
          });
          page.on("pageerror", (error) => errors.push(error.message));
          const directory = makeTempDir("trial-browser-");
          const checks = [
            {
              id: "pq.elbv2.listeners",
              status: "partial",
              gap: "denied",
              fact: "2 successful reads.",
              counts: { listed: 4, examined: 2, skipped: 1, denied: 1 },
              items: [`${"x".repeat(60)}.example.test`, "last.example.test"].map((subject) => ({
                subject,
                port: 443,
                protocol: "HTTPS",
                policy,
                detailKind: "review",
                attention: "review",
              })),
            },
            { id: paged, status: "gap", reason: "<img src=x>" },
            { id: "pq.classic.policies", status: "not-applicable", reason: "No matching input was returned." },
            {
              id: "pq.cloudfront.vpc-origin",
              status: "not-applicable",
              reason: "No matching input was returned.",
              items: [],
              counts: { listed: 0, examined: 0, skipped: 0, denied: 0 },
            },
          ];
          await publishTrialSnapshot(directory, Buffer.from(JSON.stringify({ ...report, checks })), evidence, {
            isolation: "default",
          });
          const viewer = await openTrialViewer({ directory, release, manifest });
          if (viewer.kind !== "open") throw new Error(viewer.reason);
          try {
            const origin = new URL(viewer.url).origin;
            page.on("request", (request) => {
              if (new URL(request.url()).origin !== origin) errors.push("external request");
            });
            await page.goto(viewer.url);
            await page.waitForURL(/\/coverage$/);
            const text = await page.evaluate<string>("document.body.innerText");
            for (const part of [
              "ALB & NLB Listeners",
              "Needs attention",
              "2 checks not applicable to this account",
              "Application & Network Load Balancers (ELBv2)",
              "AWS Account Identity",
              "Completed",
              "Not applicable",
              "Gaps",
              "Container isolation",
              "Partial coverage",
              "Listed 4",
              "Examined 2",
              "Skipped 1",
              "Denied 1",
              "port 443",
              policy,
              "Review the listener policy",
              "post-quantum hybrid ML-KEM",
              "last",
              "Finish & show warden setup",
            ]) {
              expect(text, `${width} ${colorScheme}${part}`).toContain(part);
            }
            expect(text).not.toContain(directory);
            expect(text).not.toMatch(/\b(?:pq|sts)\.|\d{4}-\d{2}-\d{2}T|[‹›]/);
            expect(text).toContain("<img src=x>");
            expect(await page.evaluate("document.querySelectorAll('img').length")).toBe(0);
            expect(await page.evaluate("getComputedStyle(document.documentElement).colorScheme")).toBe("dark");
            expect(await page.evaluate("document.querySelectorAll('.results > details:not([open])').length")).toBe(1);
            expect(text).not.toContain("CloudFront VPC Origins");
            expect(await page.evaluate("document.documentElement.scrollWidth - window.innerWidth")).toBe(0);
            await page.click(".results summary");
            const expanded = await page.evaluate<string>("document.body.innerText");
            expect(expanded).toContain("CloudFront VPC Origins");
            expect(expanded).toContain("Classic Load Balancer Policies");
            expect(expanded).toContain("No matching input was returned.");
            expect(await page.evaluate("document.documentElement.scrollWidth - window.innerWidth")).toBe(0);
            expect(
              await page.evaluate(
                "Array.from(document.querySelectorAll('summary')).every(el => el.getBoundingClientRect().right <= innerWidth)",
              ),
            ).toBe(true);
            await page.click("button");
            await page.waitForSelector("text=Viewer closed");
            expect(await viewer.done).toBe("closed");
            expect(errors).toEqual([]);
          } finally {
            await viewer.close();
          }
        }
      }
    } finally {
      await browser.close();
    }
  },
  60000,
);
