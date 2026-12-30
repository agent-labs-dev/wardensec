import { createHash } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

// The console's typefaces, served from the console itself (authority-and-license.md, "Fonts without a third
// party").

export interface ConsoleFont {
  // The CSS family name and weight the stylesheet asks for.
  family: "Inter" | "IBM Plex Mono";
  weight: 400 | 600;
  // The file name under assets/fonts/.
  file: string;
  // The sha256 of the file's bytes, lowercase hex. It is also the file's name on the wire.
  sha256: string;
}

export const CONSOLE_FONTS: readonly ConsoleFont[] = Object.freeze([
  {
    family: "Inter",
    weight: 400,
    file: "inter-latin-400-normal.woff2",
    sha256: "8909904ab6c872eb994093482a88a28eca2cd95912d7b6fecd72103b0dc07edc",
  },
  {
    family: "Inter",
    weight: 600,
    file: "inter-latin-600-normal.woff2",
    sha256: "f9a06e79cd3a2a20951c0f0e28f66dd0e6d3fda73911d640a2125c8fcb78f21a",
  },
  {
    family: "IBM Plex Mono",
    weight: 400,
    file: "ibm-plex-mono-latin-400-normal.woff2",
    sha256: "08949f728dc52d528e69b1667d15c89a5686a4ee9a296ff90983985f99c380f7",
  },
]);

// In the release files with its licence. No page draws with it now: the signing page sets its titles in Inter 600.
export const SIGNER_SERIF_FONT = {
  file: "newsreader-latin-600-normal.woff2",
  sha256: "05c91a26d19a61eafe7ce8e0b77eff3fd279ce994dc89f432f4cd06784935e84",
} as const;

// The licence texts that travel with the faces.
export const FONT_LICENCES: readonly string[] = Object.freeze([
  "LICENSE-newsreader.txt",
  "LICENSE-inter.txt",
  "LICENSE-ibm-plex-mono.txt",
]);

// Every file the build copies from assets/fonts/ into dist/assets/fonts/ (tools/copy-assets.ts).
export const FONT_ASSETS: readonly string[] = Object.freeze([
  ...[...CONSOLE_FONTS, SIGNER_SERIF_FONT].map((f) => `assets/fonts/${f.file}`),
  ...FONT_LICENCES.map((f) => `assets/fonts/${f}`),
  "assets/fonts/SHA256SUMS",
]);

// The Latin subset's own range, as the subset was cut.
const LATIN_RANGE =
  "U+0000-00FF,U+0131,U+0152-0153,U+02BB-02BC,U+02C6,U+02DA,U+02DC,U+0304,U+0308,U+0329,U+2000-206F,U+20AC,U+2122,U+2191,U+2193,U+2212,U+2215,U+FEFF,U+FFFD";

export function fontPath(font: ConsoleFont): string {
  return `/a/${font.sha256}.woff2`;
}

// One @font-face per file. font-display:swap, so text is never invisible while a face loads: the fallback stack draws
// it first and the face replaces it.
export const FONT_FACE_CSS = CONSOLE_FONTS.map(
  (f) =>
    `@font-face{font-family:"${f.family}";font-style:normal;font-weight:${f.weight};font-display:swap;src:url(${fontPath(f)}) format("woff2");unicode-range:${LATIN_RANGE}}`,
).join("\n");

export interface FontLocation {
  // The module the dist and src layouts resolve from; tests point it at a copied tree.
  moduleUrl?: string;
}

// Where a file is looked for: dist/assets/fonts beside the compiled dist/console (tools/copy-assets.ts puts it there),
// then assets/fonts at the repository root (tsx, vitest).
export function fontCandidates(file: string, opts: FontLocation = {}): string[] {
  const base = opts.moduleUrl ?? import.meta.url;
  return [
    fileURLToPath(new URL(`../assets/fonts/${file}`, base)),
    fileURLToPath(new URL(`../../assets/fonts/${file}`, base)),
  ];
}

const loaded = new Map<string, Buffer>();

// The bytes of one face, read once and kept. Null when the file is missing, unreadable, or does not hash to the pinned
// value. A null is a 404 at the route: the page still renders, in the fallback stack, and never in bytes nobody pinned.
export function fontBytes(font: ConsoleFont, opts: FontLocation = {}): Buffer | null {
  const key = `${opts.moduleUrl ?? ""}\n${font.sha256}`;
  const cached = loaded.get(key);
  if (cached !== undefined) return cached;
  const path = fontCandidates(font.file, opts).find((p) => existsSync(p));
  if (path === undefined) return null;
  let bytes: Buffer;
  try {
    bytes = readFileSync(path);
  } catch {
    return null;
  }
  if (createHash("sha256").update(bytes).digest("hex") !== font.sha256) return null;
  loaded.set(key, bytes);
  return bytes;
}

const BY_PATH: ReadonlyMap<string, ConsoleFont> = new Map(CONSOLE_FONTS.map((f) => [fontPath(f), f]));

// The font a request path names, or undefined. Exact paths only: a path that is not one of these seven is not a font.
export function fontForPath(pathname: string): ConsoleFont | undefined {
  return BY_PATH.get(pathname);
}
