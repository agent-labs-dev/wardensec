import { readFileSync, writeFileSync } from "node:fs";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { packDelta, readPack } from "../../src/authority/kernel/packdelta.js";
import {
  compareRelease,
  type PackChange,
  RULEPACK_CTX,
  RulePack,
  rulePackBytes,
  rulePackLine,
  rulePackSha256,
} from "../../src/release/rulepack.js";
import { FIELD_TABLE, FIELDS_SHA256 } from "../../src/rules/custom/fields.js";
import { validateRule } from "../../src/rules/custom/validate.js";

// Building a signed rule pack at the ceremony.

export class RulePackBuildError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "RulePackBuildError";
  }
}

export interface PackSource {
  readonly serial: number;
  readonly issued: string;
  readonly min_release: string;
  readonly rules: readonly unknown[];
  readonly changes: readonly unknown[];
}

export interface BuiltPack {
  readonly pack: RulePack;
  readonly bytes: Uint8Array;
  readonly sha256: string;
  readonly line: string;
}

/** The index facts of a pack file: what `index-append.ts rulepack` writes as the line. */
export function rulePackEntry(bytes: Uint8Array): { serial: number; sha256: string; issued: string } {
  let doc: unknown;
  try {
    doc = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
  } catch {
    throw new RulePackBuildError("the pack is not JSON");
  }
  const p = RulePack.safeParse(doc);
  if (!p.success) throw new RulePackBuildError("the pack is not a rule pack");
  return { serial: p.data.serial, sha256: rulePackSha256(bytes), issued: p.data.issued };
}

export function buildRulePack(source: PackSource, prev: Uint8Array | null): BuiltPack {
  const previous = prev === null ? null : readPrev(prev);
  if (previous !== null && source.serial <= previous.serial) {
    throw new RulePackBuildError(`serial ${source.serial} is not above the previous pack's ${previous.serial}`);
  }
  if (previous !== null && compareRelease(source.min_release, previous.min_release) < 0) {
    throw new RulePackBuildError("min_release goes backwards");
  }
  const draft = RulePack.safeParse({
    v: 1,
    ctx: RULEPACK_CTX,
    serial: source.serial,
    issued: source.issued,
    min_release: source.min_release,
    fields_sha256: FIELDS_SHA256,
    rules: source.rules,
    changes: source.changes,
  });
  if (!draft.success) {
    const at = draft.error.issues[0]?.path.join(".") ?? "";
    throw new RulePackBuildError(`the pack is not well formed${at === "" ? "" : ` at ${at}`}`);
  }
  const pack = draft.data;
  const seen = new Set<string>();
  for (const [n, r] of pack.rules.entries()) {
    if (seen.has(r.id)) throw new RulePackBuildError(`${r.id} appears twice`);
    seen.add(r.id);
    const v = validateRule(r, { table: FIELD_TABLE, fields_sha256: FIELDS_SHA256, pack: true });
    if (!v.ok) throw new RulePackBuildError(`${r.id} (rule ${n + 1}) is refused: ${v.code}`);
  }
  const bytes = rulePackBytes(pack);
  const facts = readPack({ serial: pack.serial, sha256: rulePackSha256(bytes) }, bytes);
  if (facts === null) throw new RulePackBuildError("the kernel cannot read this pack");
  const before =
    previous === null ? null : readPack({ serial: previous.serial, sha256: rulePackSha256(prev as Uint8Array) }, prev);
  const delta = packDelta(before ?? { serial: 0, rules: new Map() }, facts);
  const want = new Map<string, PackChange["change"]>();
  for (const id of delta.added) want.set(id, "added");
  for (const id of delta.changed) want.set(id, "changed");
  for (const id of delta.retired) want.set(id, "retired");
  // A severity alone is a change too: the delta lists it under raised or lowered.
  for (const id of [...delta.raised, ...delta.lowered]) if (!want.has(id)) want.set(id, "changed");
  const said = new Map(pack.changes.map((c) => [c.id, c.change]));
  if (said.size !== pack.changes.length) throw new RulePackBuildError("the changelog names a rule twice");
  for (const [id, kind] of want) {
    if (said.get(id) !== kind) throw new RulePackBuildError(`the changelog does not say ${id} was ${kind}`);
  }
  for (const id of said.keys()) {
    if (!want.has(id)) throw new RulePackBuildError(`the changelog names ${id}, which did not change`);
  }
  return { pack, bytes, sha256: rulePackSha256(bytes), line: rulePackLine(pack, bytes) };
}

function readPrev(bytes: Uint8Array): RulePack {
  let doc: unknown;
  try {
    doc = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
  } catch {
    throw new RulePackBuildError("the previous pack is not JSON");
  }
  const p = RulePack.safeParse(doc);
  if (!p.success) throw new RulePackBuildError("the previous pack is not a rule pack");
  return p.data;
}

// ---- command line ------------------------------------------------------------------------------------------------
//
// rulepack.ts build <source.json> --out <rulepack.json> [--prev <previous rulepack.json>] Writes the canonical pack and
// prints the `rulepack` line the ceremony appends to the index.

function opt(argv: string[], name: string): string | undefined {
  const k = argv.indexOf(name);
  return k === -1 ? undefined : argv[k + 1];
}

export function main(argv: string[], write: (s: string) => void): number {
  try {
    const [op, src] = argv;
    const out = opt(argv, "--out");
    if (op !== "build" || src === undefined || out === undefined) {
      throw new RulePackBuildError(
        "usage: rulepack.ts build <source.json> --out <rulepack.json> [--prev <rulepack.json>]",
      );
    }
    const prevArg = opt(argv, "--prev");
    const source = JSON.parse(readFileSync(src, "utf8")) as PackSource;
    const built = buildRulePack(source, prevArg === undefined ? null : readFileSync(prevArg));
    writeFileSync(out, built.bytes, { flag: "wx" });
    write(`${built.line}\n`);
    return 0;
  } catch (e) {
    write(`rulepack: ${e instanceof Error ? e.message : "failed"}\n`);
    return 1;
  }
}

if (process.argv[1] !== undefined && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  process.exitCode = main(process.argv.slice(2), (s) => process.stdout.write(s));
}
