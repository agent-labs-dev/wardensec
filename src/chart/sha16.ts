import { createHash } from "node:crypto";

// The content address every chart ConfigMap is named by, and the renderer's error. Its own module, with no import but
// node:crypto, so the scanner's collectors can check a live ConfigMap against its name with the function the render
// named it with (src/egress/address.ts); src/chart/render-lite.ts re-exports both.

export class ChartRenderError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "ChartRenderError";
  }
}

const isObject = (v: unknown): v is Record<string, unknown> => v !== null && typeof v === "object" && !Array.isArray(v);

const LONE_SURROGATE = /[\ud800-\udbff](?![\udc00-\udfff])|(?<![\ud800-\udbff])[\udc00-\udfff]/;

/** The content address of a ConfigMap's data: the first sixteen hex of SHA-256 over its canonical JSON (RFC 8785). */
export function configSha16(data: Record<string, string>): string {
  if (!isObject(data)) throw new ChartRenderError("data does not canonicalize");
  const keys = Object.keys(data).sort();
  for (const k of [...keys, ...keys.map((x) => data[x])]) {
    if (typeof k !== "string" || LONE_SURROGATE.test(k)) throw new ChartRenderError("data does not canonicalize");
  }
  const c = `{${keys.map((k) => `${JSON.stringify(k)}:${JSON.stringify(data[k])}`).join(",")}}`;
  return createHash("sha256").update(c, "utf8").digest("hex").slice(0, 16);
}
