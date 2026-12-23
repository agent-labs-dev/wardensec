import { createHash } from "node:crypto";
import { lstatSync, readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { parse } from "yaml";
import { INSTALL_IMAGE_REF_PATTERN } from "../../src/release/image-source.js";
import { SEMVER } from "../../src/release/text.js";
import { stripYamlComments } from "./comment-text.js";
import { gzipFixed, readMaybeGzipTar, writeTar } from "./tar.js";

// The chart archive and its OCI manifest.

export class ChartError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "ChartError";
  }
}

export const CHART_NAME = "wardensec";
export const HELM_CONFIG = "application/vnd.cncf.helm.config.v1+json";
export const HELM_LAYER = "application/vnd.cncf.helm.chart.content.v1.tar+gzip";
export const OCI_MANIFEST = "application/vnd.oci.image.manifest.v1+json";

// Helm's Chart.Metadata JSON field order, so the config blob reads as Helm writes it.
const METADATA_ORDER = [
  "name",
  "home",
  "sources",
  "version",
  "description",
  "keywords",
  "maintainers",
  "icon",
  "apiVersion",
  "condition",
  "tags",
  "appVersion",
  "deprecated",
  "annotations",
  "kubeVersion",
  "dependencies",
  "type",
] as const;

const sha256 = (b: Uint8Array) => createHash("sha256").update(b).digest("hex");

export type ChartOci = { config: Buffer; manifest: Buffer; manifestDigest: string };
export type PackedChart = ChartOci & { name: string; version: string; tgz: Buffer; tgzSha256: string };

/** A chart file as the release packs it: a YAML file loses its whole-line comments, any other file is as committed. */
function shippedChartFile(path: string, data: Buffer): Buffer {
  return /\.ya?ml$/.test(path) ? Buffer.from(stripYamlComments(data.toString("utf8")), "utf8") : data;
}

function files(root: string, rel = ""): { path: string; data: Buffer }[] {
  const out: { path: string; data: Buffer }[] = [];
  for (const name of readdirSync(join(root, rel)).sort()) {
    const r = rel === "" ? name : `${rel}/${name}`;
    const st = lstatSync(join(root, r));
    if (st.isDirectory()) out.push(...files(root, r));
    else if (st.isFile()) out.push({ path: r, data: shippedChartFile(r, readFileSync(join(root, r))) });
    else throw new ChartError(`${r}: only regular files and directories are packed`);
  }
  return out;
}

function metadata(chartYaml: Buffer): Record<string, unknown> {
  let m: unknown;
  try {
    m = parse(chartYaml.toString("utf8"));
  } catch {
    throw new ChartError("Chart.yaml does not parse");
  }
  if (m === null || typeof m !== "object" || Array.isArray(m)) throw new ChartError("Chart.yaml is not a mapping");
  const meta = m as Record<string, unknown>;
  if (meta.apiVersion !== "v2") throw new ChartError("Chart.yaml apiVersion must be v2");
  if (meta.name !== CHART_NAME) throw new ChartError(`Chart.yaml name must be ${CHART_NAME}`);
  if (typeof meta.version !== "string" || !SEMVER.test(meta.version)) throw new ChartError("Chart.yaml version");
  for (const k of Object.keys(meta)) {
    if (!(METADATA_ORDER as readonly string[]).includes(k)) throw new ChartError(`Chart.yaml: unknown key ${k}`);
  }
  return meta;
}

/** The Helm OCI config and manifest for a chart archive, from the archive's own Chart.yaml. */
export function chartOci(tgzBytes: Buffer, chartYaml: Buffer, sourceDateEpoch: number): ChartOci {
  const meta = metadata(chartYaml);
  const ordered: Record<string, unknown> = {};
  for (const k of METADATA_ORDER) if (meta[k] !== undefined) ordered[k] = meta[k];
  const config = Buffer.from(JSON.stringify(ordered), "utf8");
  const manifest = Buffer.from(
    JSON.stringify({
      schemaVersion: 2,
      mediaType: OCI_MANIFEST,
      config: { mediaType: HELM_CONFIG, digest: `sha256:${sha256(config)}`, size: config.length },
      layers: [{ mediaType: HELM_LAYER, digest: `sha256:${sha256(tgzBytes)}`, size: tgzBytes.length }],
      annotations: {
        "org.opencontainers.image.created": new Date(sourceDateEpoch * 1000).toISOString().replace(".000Z", "Z"),
        "org.opencontainers.image.title": CHART_NAME,
        "org.opencontainers.image.version": meta.version,
      },
    }),
    "utf8",
  );
  return { config, manifest, manifestDigest: `sha256:${sha256(manifest)}` };
}

/** Pack the chart directory `dir` (its Chart.yaml at the top) deterministically. */
export function packChart(dir: string, sourceDateEpoch: number, installImage = false): PackedChart {
  if (!Number.isSafeInteger(sourceDateEpoch) || sourceDateEpoch < 1) throw new ChartError("SOURCE_DATE_EPOCH");
  const all = files(dir);
  if (installImage) {
    const valuesSchema = all.find((f) => f.path === "values.schema.json");
    if (valuesSchema === undefined) throw new ChartError("values.schema.json missing");
    const schema = JSON.parse(valuesSchema.data.toString());
    const ref = schema.properties.image.properties.ref;
    ref.pattern = INSTALL_IMAGE_REF_PATTERN;
    ref.description = "Install-owned ECR repository at the signed release image index";
    valuesSchema.data = Buffer.from(`${JSON.stringify(schema, null, 2)}\n`);
  }
  const chartYaml = all.find((f) => f.path === "Chart.yaml");
  if (chartYaml === undefined) throw new ChartError("Chart.yaml missing");
  const version = metadata(chartYaml.data).version as string;
  const tgz = gzipFixed(
    writeTar(
      all.map((f) => ({ path: `${CHART_NAME}/${f.path}`, data: f.data })),
      sourceDateEpoch,
    ),
  );
  return {
    name: `warden-${version}.tgz`,
    version,
    tgz,
    tgzSha256: sha256(tgz),
    ...chartOci(tgz, chartYaml.data, sourceDateEpoch),
  };
}

// ---- the manifests ------------------------------------------------------------------------------------

/** A chart manifest: a template reconcile renders and the hands apply, as the archive carries it. */
export type ChartManifest = { name: string; sha256: string; bytes: Buffer };

const MANIFEST = /^templates\/[A-Za-z0-9][A-Za-z0-9._-]*\.yaml$/;

/**
 * Every manifest a chart archive carries: its `templates/*.yaml` files, named `templates/<file>` as the reference
 * render names them (src/release/derive/render.ts), in byte order.
 */
export function chartManifests(tgz: Buffer): ChartManifest[] {
  const prefix = `${CHART_NAME}/`;
  const out: ChartManifest[] = [];
  for (const e of readMaybeGzipTar(tgz)) {
    if (e.type !== "file" || !e.path.startsWith(prefix)) continue;
    const name = e.path.slice(prefix.length);
    if (MANIFEST.test(name)) out.push({ name, sha256: sha256(e.data), bytes: e.data });
  }
  return out.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
}

/**
 * The manifests of the archive a release names, and only of it: the archive must hash to the release's
 * `chart.tgz_sha256`, its OCI manifest (recomputed from the archive alone and the release's SOURCE_DATE_EPOCH) must be
 * `chart.oci_manifest`, and its Chart.yaml must state `chart.version`.
 */
export function releasedChartManifests(
  tgz: Buffer,
  chart: { version: string; tgz_sha256: string; oci_manifest: string },
  sourceDateEpoch: number,
): ChartManifest[] {
  if (sha256(tgz) !== chart.tgz_sha256) throw new ChartError("the archive is not the release's chart");
  const chartYaml = readMaybeGzipTar(tgz).find((e) => e.type === "file" && e.path === `${CHART_NAME}/Chart.yaml`);
  if (chartYaml === undefined) throw new ChartError("Chart.yaml missing");
  if (metadata(chartYaml.data).version !== chart.version)
    throw new ChartError("the chart's version is not the release's");
  if (chartOci(tgz, chartYaml.data, sourceDateEpoch).manifestDigest !== chart.oci_manifest) {
    throw new ChartError("the chart's OCI manifest is not the release's");
  }
  return chartManifests(tgz);
}
