import { createHash } from "node:crypto";
import { type ParamsManifest, readParamsManifest } from "../authority/kernel/kinds/install-params.js";
import { manifestJson } from "../authority/kernel/kinds/release-adopt.js";
import type { ReleaseObjects } from "../authority/trust-facts.js";
import { readStockedFacts } from "../release/text.js";

/** One release's params.json by content address from its release.txt, or null when it is absent or does not hash. */
export async function readParamsOf(o: Pick<ReleaseObjects, "get">, release: string): Promise<ParamsManifest | null> {
  const text = await o.get(`sha256/${release}`);
  const parsed = text === null ? null : readStockedFacts(text, release);
  const line = parsed?.ok === true ? parsed.facts.files.get("params.json") : undefined;
  if (line === undefined || !/^[0-9a-f]{64}$/.test(line)) return null;
  const bytes = await o.get(`sha256/${line}`);
  if (bytes === null || createHash("sha256").update(bytes).digest("hex") !== line) return null;
  return readParamsManifest(manifestJson(bytes));
}
