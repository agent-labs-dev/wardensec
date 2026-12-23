import { headRelease } from "../../gate/__fixtures__/head-world.js";
import { BUILT_IN, Bucket, indexText, stock } from "../../gate/__fixtures__/stocked.js";
import { verifyStocked } from "../../gate/release-load.js";
import { chartArchiveName } from "../../release/blob.js";
import { stockKey } from "../../release/stock.js";
import type { ReleaseDirPort } from "../a03.js";
import type { StockInput } from "../stock.js";
export async function signJourneyDirectory(source: ReleaseDirPort) {
  const sample = headRelease({ ecs: true });
  const files: Record<string, Uint8Array> = {};
  for (const name of Object.keys(sample.m.files)) {
    const bytes = source.release.read(name) ?? sample.contents.get(name);
    files[name] = bytes ?? (name.endsWith(".yaml") ? Buffer.from("Resources: {}\n") : Buffer.from(name));
  }
  const from = source.release.verified;
  const chart = source.release.read(chartArchiveName(from.text.chart.version));
  if (!chart) throw new Error("Missing CLI chart");
  files[chartArchiveName(sample.m.chart.version)] = chart;
  const gateZip = files["wardensec-gate.zip"];
  if (!gateZip) throw new Error("Missing gate archive");
  const rel = headRelease({
    release: from.text.release,
    ecs: true,
    minLauncher: 3,
    gateZip,
    files,
    chart,
    image: { ...sample.m.image, ...from.text.image },
  });
  const dist = new Bucket();
  stock(dist, rel as Parameters<typeof stock>[1], [
    indexText({ serial: 1, releases: [rel as Parameters<typeof stock>[1]] }),
  ]);
  const approved = await verifyStocked(dist, rel.sha, BUILT_IN, true);
  if (!approved.ok) throw new Error(approved.detail);
  const manifest = await dist.get(stockKey(rel.sha));
  if (!manifest) throw new Error("Missing signed stock");
  const sigs: StockInput["sigs"][number][] = [],
    roots: StockInput["roots"][number][] = [],
    indexes: StockInput["indexes"][number][] = [];
  for (const entry of Buffer.from(manifest).toString().trim().split("\n")) {
    const parts = entry.split(" ");
    const bytes = await dist.get(`sha256/${parts.at(-1)?.slice(7)}`);
    if (!bytes) throw new Error("Missing signed file");
    if (parts[0] === "sig")
      sigs.push({ file: parts[1] as StockInput["sigs"][number]["file"], kid: String(parts[2]), bytes });
    if (parts[0] === "root" || parts[0] === "index")
      (parts[0] === "root" ? roots : indexes).push({ serial: Number(parts[1]), bytes });
  }
  Object.assign(source.release.verified, approved.release);
  Object.assign(source.release, { read: (name: string) => rel.contents.get(name) ?? null });
  Object.assign(source.bytes, { json: rel.json, text: rel.text, sigs, roots, indexes, bootstrapEligible: true });
  return rel;
}
