import { readFileSync, statSync } from "node:fs";
import { fileURLToPath } from "node:url";

/** The map baked into the image (tools/copy-assets.ts copies the release's techniques.json to dist/). */
export const BAKED_MAP = fileURLToPath(new URL("../techniques.json", import.meta.url));
// A map is tens of kilobytes; a file far larger is not one, and is refused before it is read.
export const MAP_MAX_BYTES = 1 << 20;

export function readBakedMap(): string | null {
  return readMapFile(BAKED_MAP) ?? readMapFile(fileURLToPath(new URL("../../techniques.json", import.meta.url)));
}

export function readMapFile(path: string): string | null {
  try {
    if (statSync(path).size > MAP_MAX_BYTES) return null;
    return readFileSync(path, "utf8");
  } catch {
    return null;
  }
}
