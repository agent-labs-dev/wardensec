import { createHash } from "node:crypto";

// The builders' comparison.

export class DigestSetMismatch extends Error {
  constructor(message: string) {
    super(message);
    this.name = "DigestSetMismatch";
  }
}

export const BUILDER_IDS = ["ci", "ceremony-a"] as const;
export type BuilderId = (typeof BUILDER_IDS)[number];

const LINE = /^file ([a-z0-9][a-z0-9.-]{0,63}) sha256:[0-9a-f]{64} [1-9][0-9]{0,9}$/;

/** The `file` lines of a digest set by name; a set that is not well formed is a mismatch, never a partial read. */
function lines(set: Uint8Array, who: string): Map<string, string> {
  const text = Buffer.from(set).toString("latin1");
  const all = text.split("\n");
  if (all.pop() !== "" || all.pop() !== "end") throw new DigestSetMismatch(`${who}: digest set is truncated`);
  const out = new Map<string, string>();
  let prev = "";
  for (const l of all) {
    const m = LINE.exec(l);
    if (m === null) throw new DigestSetMismatch(`${who}: digest set line is not well formed`);
    const name = m[1] as string;
    if (name <= prev) throw new DigestSetMismatch(`${who}: digest set is not sorted (${name})`);
    prev = name;
    out.set(name, l);
  }
  return out;
}

/** Stop on any difference between my digest set and another builder's, naming the first file that differs. */
export function compareDigestSets(mine: Uint8Array, theirs: Uint8Array, who: string): void {
  const a = lines(mine, "this builder");
  const b = lines(theirs, who);
  const names = [...new Set([...a.keys(), ...b.keys()])].sort();
  for (const n of names) {
    const [x, y] = [a.get(n), b.get(n)];
    if (x === undefined) throw new DigestSetMismatch(`${n}: only ${who} built it`);
    if (y === undefined) throw new DigestSetMismatch(`${n}: ${who} did not build it`);
    if (x !== y) throw new DigestSetMismatch(`${n}: differs from ${who}`);
  }
  if (!Buffer.from(mine).equals(Buffer.from(theirs))) throw new DigestSetMismatch(`digest set differs from ${who}`);
}

export function digestSetSha256(bytes: Uint8Array): string {
  if (!lines(bytes, "builder").size) throw new DigestSetMismatch("empty builder digest set");
  return createHash("sha256").update(bytes).digest("hex");
}

/** The one digest set hash every builder shares, in BUILDER_IDS order; any disagreement is refused. */
export function agreedDigestSet(sets: readonly Uint8Array[]): string {
  if (sets.length !== BUILDER_IDS.length)
    throw new DigestSetMismatch(`${BUILDER_IDS.length} builders' digest sets are required`);
  const first = sets[0] as Uint8Array;
  for (let k = 1; k < sets.length; k++) compareDigestSets(first, sets[k] as Uint8Array, BUILDER_IDS[k] as string);
  return digestSetSha256(first);
}
