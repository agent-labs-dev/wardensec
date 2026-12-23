// Shared advisory snapshot names and the README row shape: the vendor refresh tool writes them and the
// release baseline reader in the public source checks them, so both read the constants from here.

export const ADVISORIES_DIR = "advisories";
export const MANIFEST_FILE = "manifest.json";
export const DELEGATION_FILE = "delegation";
export const shardFileName = (shard: string): string => `${shard}.ndjson.gz`;

/** The marks the README section's table sits between; the refresh tool rewrites what is between them. */
export const README_BEGIN = "<!-- advisories:begin -->";
export const README_END = "<!-- advisories:end -->";

const DAY_MS = 86_400_000;
/** A delegation that lapses within this long of the release build is refused. */
export const MIN_DELEGATION_RUNWAY_MS = 7 * DAY_MS;

export interface ReadmeRow {
  readonly seq: number;
  readonly serial: number;
  readonly issued: string;
  readonly delegation_serial: number;
  readonly delegation_not_after: string;
  readonly sha256: string;
  readonly bytes: number;
  readonly records: number;
}

/** The row a README holds between its marks, or null when it holds none (no snapshot has been taken). */
export function parseReadmeRow(readme: string): ReadmeRow | null {
  const a = readme.indexOf(README_BEGIN);
  const b = readme.indexOf(README_END);
  if (a === -1 || b === -1 || b < a) return null;
  const cell = (label: string): string | null =>
    new RegExp(`^\\| ${label} \\| \`?([^|\`]+?)\`? \\|$`, "m").exec(readme.slice(a, b))?.[1] ?? null;
  const num = (label: string): number | null => {
    const v = cell(label);
    return v === null || !/^\d+$/.test(v) ? null : Number(v);
  };
  const seq = num("seq");
  const serial = num("serial");
  const dserial = num("delegation serial");
  const bytes = num("shard bytes");
  const records = num("records");
  const issued = cell("issued");
  const notAfter = cell("delegation not_after");
  const sha = cell("manifest sha256");
  if (
    seq === null ||
    serial === null ||
    dserial === null ||
    bytes === null ||
    records === null ||
    issued === null ||
    notAfter === null ||
    sha === null
  )
    return null;
  return {
    seq,
    serial,
    issued,
    delegation_serial: dserial,
    delegation_not_after: notAfter,
    sha256: sha,
    bytes,
    records,
  };
}
