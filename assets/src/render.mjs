// Renders the README images from the HTML sources beside this file.
// Usage: node assets/src/render.mjs   (needs the `playwright` package; install it locally
// or point PLAYWRIGHT_PACKAGE at an installed copy).
// Fails loudly unless both Geist families load, no banned string appears in the sources,
// and every rendered text node measures at least 17 CSS px (= 34 px in the 2x master,
// about 13.4 px at GitHub's 1012 px README width).
import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { dirname, join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const assets = join(here, "..");

let chromium;
try {
  ({ chromium } = await import("playwright"));
} catch {
  try {
    ({ chromium } = createRequire(import.meta.url)(process.env.PLAYWRIGHT_PACKAGE ?? "playwright"));
  } catch {
    throw new Error(
      "Playwright is not installed. Install it locally (for example `npm install playwright`) or set PLAYWRIGHT_PACKAGE to an installed copy, then run node assets/src/render.mjs again.",
    );
  }
}

const BANNED = [
  "PUBLIC BETA",
  "17+",
  "Zero-Trust",
  "zero-trust",
  "NO PHONE HOME",
  "OPTIONAL EE",
  "Verified",
  "Defend Ready",
];
const jobs = [
  { src: "readme-hero.html", out: "readme-hero-dark.png", theme: "dark", width: 1280, height: 420 },
  { src: "readme-hero.html", out: "readme-hero-light.png", theme: "light", width: 1280, height: 420 },
  { src: "architecture.html", out: "architecture-boundary.png", theme: "dark", width: 1280, height: 610 },
];

for (const job of jobs) {
  const html = readFileSync(join(here, job.src), "utf8");
  for (const word of BANNED) {
    if (html.includes(word)) throw new Error(`${job.src}: banned string "${word}"`);
  }
  if (/\bv\d+\.\d+/i.test(html)) throw new Error(`${job.src}: version string baked into pixels`);
}

const browser = await chromium.launch();
try {
  for (const job of jobs) {
    const page = await browser.newPage({
      viewport: { width: job.width, height: job.height },
      deviceScaleFactor: 2,
    });
    await page.goto(pathToFileURL(join(here, job.src)).href);
    await page.evaluate((theme) => {
      document.documentElement.dataset.theme = theme;
    }, job.theme);
    const check = await page.evaluate(async () => {
      await document.fonts.ready;
      const sans = document.fonts.check('16px "Geist Variable"');
      const mono = document.fonts.check('16px "Geist Mono Variable"');
      let min = Number.POSITIVE_INFINITY;
      let smallest = "";
      const walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
      for (let node = walker.nextNode(); node; node = walker.nextNode()) {
        if (!node.textContent.trim()) continue;
        const size = Number.parseFloat(getComputedStyle(node.parentElement).fontSize);
        if (size < min) {
          min = size;
          smallest = node.textContent.trim().slice(0, 40);
        }
      }
      return { sans, mono, min, smallest };
    });
    if (!check.sans || !check.mono) {
      throw new Error(`${job.src}: Geist fonts not loaded (sans=${check.sans} mono=${check.mono})`);
    }
    if (check.min < 17) {
      throw new Error(`${job.src}: smallest text ${check.min}px ("${check.smallest}") is under the 17px floor`);
    }
    await page.screenshot({ path: join(assets, job.out) });
    process.stdout.write(`${job.out}: ok (smallest text ${check.min}px CSS)\n`);
    await page.close();
  }
} finally {
  await browser.close();
}
