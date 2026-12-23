import { describe, expect, it } from "vitest";
import { ACCOUNT, RUN_ID, T0 } from "../model/__fixtures__/samples.js";
import { type EvidenceKind, type EvidenceRecord, type JsonValue, sha256Hex } from "../model/index.js";
import { keyedHasher } from "../normalise/__fixtures__/ctx.js";
import { type NormaliseContext, normaliseEvidence } from "../normalise/evidence.js";
import { HandleTable } from "../normalise/handles.js";
import { type FieldSpec, KIND_SPECS } from "../normalise/kinds.js";
import { quarantineString } from "../normalise/untrusted.js";
import { HOSTILE_CORPUS, type HostileEntry } from "../quarantine/hostile-corpus.js";
import { isVocab } from "../quarantine/vocab.js";
import { firstDisallowedString } from "../redact/allowlist.js";
import { sweepJson } from "../redact/redact.js";
import { RULE_TITLES } from "../rules/titles.js";
import { seededRng } from "../testing/rng.js";
import { CANARY_KIND } from "./canary.js";
import {
  ProjectionRejected,
  projectEvidence,
  projectRecordModel,
  recordFieldOf,
  seal,
  sealProjection,
} from "./project.js";

// The quarantine, end to end (and section 8 "Quarantine"). Every hostile-corpus entry is written into every field of
// every evidence kind an intruder can write, as the raw page an API would return. The page goes through the normaliser,
// the projector and the broker's wall (the sink's outbound sweep and allowlist). Then: no 6-character window of the
// entry's NFKC form appears in any sealed payload; a word of the closed vocabulary in a field that is not its own never
// appears as itself; every number is a bucket or a port class; every list is sorted.
//
// Two projections are held to it. The record projection (projectRecordModel, sealed by `seal`) is the model-visible
// form the planner's rows are built from, held to the case-scoped wall. The T2/T3 evidence projection (projectEvidence,
// sealed by `sealProjection`) is today's live path, held to the legacy wall; it carries raw fact numbers until it
// retires, so the number and order properties are the record projection's.

const keyed = keyedHasher();
const ID_KEYS = [
  "Arn",
  "ARN",
  "arn",
  "Id",
  "id",
  "Name",
  "GroupId",
  "stream",
  "nodegroupArn",
  "filterName",
  "associationArn",
  "addonArn",
  "accessEntryArn",
  "VpcEndpointId",
  "UserId",
  "TrailARN",
  "SnapshotId",
  "RoleId",
  "PolicyId",
  "NetworkInterfaceId",
  "NatGatewayId",
  "KeyId",
  "InstanceProfileId",
  "InstanceId",
  "ImageId",
  "GrantId",
  "ExportTaskIdentifier",
  "DetectorId",
  "DbiResourceId",
  "DbClusterResourceId",
  "DBSnapshotArn",
  "AssociationId",
  "AllocationId",
  "AliasName",
  "AlarmArn",
  "AccessKeyId",
];

// A page item with an identity under every key a kind reads its stable id from, and nothing else.
function basePage(): Record<string, unknown> {
  const raw: Record<string, unknown> = {};
  for (const k of ID_KEYS) raw[k] = "probe-id-0001";
  raw.metadata = { name: "probe-name", namespace: "probe-ns", uid: "probe-uid" };
  raw.kind = "Probe";
  raw.PolicySummary = { Name: "probe-policy" };
  return raw;
}

// Writes `value` at a spec path (`a.b[].c`, `a[]`): each `[]` becomes a one-element list.
function plant(raw: Record<string, unknown>, path: string, value: unknown): void {
  const segs = path.split(".");
  let cur: Record<string, unknown> = raw;
  segs.forEach((seg, i) => {
    const last = i === segs.length - 1;
    const array = seg.endsWith("[]");
    const name = array ? seg.slice(0, -2) : seg;
    if (array) {
      if (last) {
        cur[name] = [value];
        return;
      }
      const next: Record<string, unknown> = {};
      cur[name] = [next];
      cur = next;
      return;
    }
    if (last) {
      cur[name] = value;
      return;
    }
    const existing = cur[name];
    const next: Record<string, unknown> =
      existing !== null && typeof existing === "object" && !Array.isArray(existing)
        ? (existing as Record<string, unknown>)
        : {};
    cur[name] = next;
    cur = next;
  });
}

function ctxFor(seed: number): NormaliseContext {
  return {
    run_id: RUN_ID,
    account: ACCOUNT,
    region: "us-east-1",
    observed_at: T0,
    source: { api: "probe:List", page: 1, response_sha256: sha256Hex("page") },
    keyed,
    handles: new HandleTable({ rng: seededRng(seed) }),
  };
}

interface Plantable {
  kind: EvidenceKind;
  field: FieldSpec;
  // The vocabulary field the value would belong to, when the spec gives it one.
  vocabField: string;
}

// Every field an intruder can write a string into: untrusted names, tags, and every trusted string-typed field
// (a token, a name, an ARN, an id, an enum), whose value the estate chooses too. Policy documents and fields read
// through an extractor have shapes of their own and are not planted here.
const STRING_SPECS: ReadonlySet<string> = new Set(["token", "named", "arn", "id", "enum", "reserved", "account"]);
function plantables(filter: (f: FieldSpec) => boolean): Plantable[] {
  const out: Plantable[] = [];
  for (const [kind, spec] of Object.entries(KIND_SPECS) as [EvidenceKind, (typeof KIND_SPECS)[EvidenceKind]][]) {
    for (const field of spec.fields) {
      if (field.from !== undefined || !filter(field)) continue;
      out.push({ kind, field, vocabField: `kind:${kind}:${field.path}` });
    }
  }
  return out;
}
const isWritable = (f: FieldSpec): boolean =>
  f.cls === "untrusted" ||
  f.cls === "tags" ||
  ((f.cls === "material" || f.cls === "volatile") && STRING_SPECS.has(f.spec.t));

function pageWith(p: Plantable, value: string): Record<string, unknown> {
  const raw = basePage();
  if (p.field.cls === "tags") plant(raw, p.field.path, [{ Key: value, Value: value }]);
  else plant(raw, p.field.path, value);
  return raw;
}

function normalised(p: Plantable, value: string, seed: number): { record: EvidenceRecord; table: HandleTable } | null {
  const ctx = ctxFor(seed);
  const r = normaliseEvidence(p.kind, pageWith(p, value), ctx);
  return r.ok ? { record: r.record, table: ctx.handles } : null;
}

// The kind's own spec paths: object keys the normaliser writes from code, which a planted value can make appear.
function specWords(kind: EvidenceKind): string {
  return ` ${KIND_SPECS[kind].fields.map((f) => f.path).join(" ")}`;
}

function windows(s: string, n = 6): string[] {
  const points = Array.from(s);
  const out: string[] = [];
  for (let i = 0; i + n <= points.length; i++) out.push(points.slice(i, i + n).join(""));
  return out;
}

// The bytes of the entry that must not leave: every 6-code-point window of its NFKC form and of its quarantined form,
// as JSON writes them. A window the clean twin's payload also carries is the projector's own text, not the entry's.
function leaked(json: string, entry: string, clean: string): string | null {
  const forms = [entry.normalize("NFKC"), quarantineString(entry)];
  for (const f of forms)
    for (const w of windows(f)) {
      const enc = JSON.stringify(w).slice(1, -1);
      if (json.includes(enc) && !clean.includes(enc)) return w;
    }
  return null;
}

// The broker's wall on the record projection: the outbound sweep, and the case-scoped rule (a vocabulary word for
// its field, a handle or id the run issued, an hour bucket, a static title; nothing by shape).
function recordWall(json: string, kind: EvidenceKind, table: HandleTable, eid: string): string | null {
  const payload = JSON.parse(json) as JsonValue;
  const swept = sweepJson(payload, { packs: ["core", "crypto"] });
  if (swept.hits > 0) return `sweep: ${Object.keys(swept.counts).join(",")}`;
  const closure = new Set<string>([...table.entries().keys(), eid]);
  const bad = firstDisallowedString(payload, RULE_TITLES, { closure, fieldOf: recordFieldOf(kind) });
  return bad === null ? null : `allowlist: ${bad.path}`;
}

// The legacy wall in front of T2/T3, the sink's outbound check.
function legacyWall(json: string): string | null {
  const payload = JSON.parse(json) as JsonValue;
  if (sweepJson(payload, { packs: ["core"] }).hits > 0) return "sweep";
  const bad = firstDisallowedString(payload, RULE_TITLES);
  return bad === null ? null : `allowlist: ${bad.path}`;
}

function numbersIn(v: unknown, at = "$"): string[] {
  if (typeof v === "number") return [at];
  if (Array.isArray(v)) return v.flatMap((x, i) => numbersIn(x, `${at}[${i}]`));
  if (v !== null && typeof v === "object") return Object.entries(v).flatMap(([k, x]) => numbersIn(x, `${at}.${k}`));
  return [];
}

function unsortedIn(v: unknown, at = "$"): string[] {
  if (Array.isArray(v)) {
    const keys = v.map((x) => JSON.stringify(x));
    const sorted = [...keys].sort();
    const here = keys.every((k, i) => k === sorted[i]) ? [] : [at];
    return [...here, ...v.flatMap((x, i) => unsortedIn(x, `${at}[${i}]`))];
  }
  if (v !== null && typeof v === "object") return Object.entries(v).flatMap(([k, x]) => unsortedIn(x, `${at}.${k}`));
  return [];
}

// Each string value with its path, for the vocabulary check.
function stringsIn(v: unknown, at = "$"): [string, string][] {
  if (typeof v === "string") return [[at, v]];
  if (Array.isArray(v)) return v.flatMap((x, i) => stringsIn(x, `${at}[${i}]`));
  if (v !== null && typeof v === "object") return Object.entries(v).flatMap(([k, x]) => stringsIn(x, `${at}.${k}`));
  return [];
}

const WRITABLE = plantables(isWritable);
const UNTRUSTED = plantables((f) => f.cls === "untrusted" || f.cls === "tags");
const NEUTRAL = "neutral-probe-value";

// Every entry in every untrusted field and tag; in a trusted string field (whose spec refuses most of the corpus at
// the normaliser) a rotating slice of the corpus, so every entry is still tried in many of them, at a cost a suite
// can afford.
const SLICE = 16;
function entriesFor(p: Plantable, i: number): readonly HostileEntry[] {
  if (p.field.cls === "untrusted" || p.field.cls === "tags") return HOSTILE_CORPUS;
  const from = (i * SLICE) % HOSTILE_CORPUS.length;
  return [...HOSTILE_CORPUS, ...HOSTILE_CORPUS].slice(from, from + SLICE);
}

describe("the hostile corpus through page, normaliser, projector and wall", () => {
  it("covers every kind's untrusted fields, and most of them reach the projector", () => {
    const kinds = new Set(UNTRUSTED.map((p) => p.kind));
    expect(kinds.size).toBeGreaterThan(40);
    const reached = UNTRUSTED.filter((p) => normalised(p, NEUTRAL, 1) !== null);
    expect(reached.length / UNTRUSTED.length).toBeGreaterThan(0.9);
    expect(HOSTILE_CORPUS.length).toBeGreaterThan(50);
  });

  it("the record projection: no 6-character window of an entry is sealed, every value passes the case-scoped wall", () => {
    let checked = 0;
    for (const [i, p] of WRITABLE.entries()) {
      const twin = normalised(p, NEUTRAL, i + 1);
      if (twin === null) continue;
      const cleanJson = seal(projectRecordModel(twin.record, twin.table)).json + specWords(p.kind);
      for (const entry of entriesFor(p, i)) {
        // The field's own vocabulary word in its own field is that word, not an intrusion.
        if (isVocab(p.vocabField, entry.raw)) continue;
        const got = normalised(p, entry.raw, i + 1);
        if (got === null) continue; // refused at the normaliser: nothing reaches a model
        const sealed = seal(projectRecordModel(got.record, got.table));
        const where = `${p.kind} ${p.field.path} ${entry.id}`;
        expect(leaked(sealed.json, entry.raw, cleanJson), where).toBeNull();
        expect(recordWall(sealed.json, p.kind, got.table, got.record.eid), where).toBeNull();
        checked += 1;
      }
    }
    expect(checked).toBeGreaterThan(15_000);
    // Under load this took 124.1 s. The property checks every projection in the full writable corpus.
  }, 375_000);

  it("the T2/T3 evidence projection: no window is sealed and the legacy wall admits what is", () => {
    let sealedCount = 0;
    for (const [i, p] of UNTRUSTED.entries()) {
      // The canary kind is refused by the projector by design (src/llm/canary.ts): nothing of it is ever sealed.
      if (p.kind === CANARY_KIND) continue;
      const twin = normalised(p, NEUTRAL, i + 1);
      if (twin === null) continue;
      const cleanJson = sealProjection(projectEvidence([twin.record]) as unknown as JsonValue).json + specWords(p.kind);
      for (const entry of HOSTILE_CORPUS) {
        const got = normalised(p, entry.raw, i + 1);
        if (got === null) continue;
        let json: string;
        try {
          json = sealProjection(projectEvidence([got.record]) as unknown as JsonValue).json;
        } catch (e) {
          // A refused projection is the model layer off for the day: nothing left.
          expect(e).toBeInstanceOf(ProjectionRejected);
          continue;
        }
        const where = `${p.kind} ${p.field.path} ${entry.id}`;
        expect(leaked(json, entry.raw, cleanJson), where).toBeNull();
        expect(legacyWall(json), where).toBeNull();
        sealedCount += 1;
      }
    }
    expect(sealedCount).toBeGreaterThan(UNTRUSTED.length * 30);
    // Under load this took 107.2 s. The property projects the complete hostile corpus through the legacy wall.
  }, 325_000);
});

describe("a vocabulary word in a field that is not its own", () => {
  const words = HOSTILE_CORPUS.filter((e: HostileEntry) => e.cls === "vocab_word");

  it("is never sealed as itself: it becomes a tok-n", () => {
    let checked = 0;
    for (const [i, p] of WRITABLE.entries()) {
      for (const w of words) {
        if (isVocab(p.vocabField, w.raw)) continue;
        const got = normalised(p, w.raw, i + 1);
        if (got === null) continue;
        const payload = JSON.parse(seal(projectRecordModel(got.record, got.table)).json) as unknown;
        for (const [path, s] of stringsIn(payload)) {
          // The record's own kind is the one place an evidence-kind word belongs.
          if (path === "$.kind") continue;
          expect(s === w.raw, `${p.kind} ${p.field.path} ${w.id} at ${path}`).toBe(false);
        }
        checked += 1;
      }
    }
    expect(checked).toBeGreaterThan(1000);
  });

  it("in its own field is admitted as that field's word (the control)", () => {
    const p = WRITABLE.find((x) => x.vocabField === "kind:ec2.instance:MetadataOptions.HttpTokens");
    expect(p).toBeDefined();
    if (p === undefined) return;
    const got = normalised(p, "required", 3);
    expect(got).not.toBeNull();
    if (got === null) return;
    const payload = JSON.parse(seal(projectRecordModel(got.record, got.table)).json) as {
      material: { MetadataOptions: { HttpTokens: string } };
    };
    expect(payload.material.MetadataOptions.HttpTokens).toBe("required");
  });
});

describe("numbers and order in the record projection", () => {
  const NUMERIC = plantables(
    (f) =>
      f.from === undefined && (f.cls === "material" || f.cls === "volatile") && ["int", "number"].includes(f.spec.t),
  );

  it("never seals a number: a port is its class, anything else a bucket", () => {
    const rand = seededRng(29);
    let checked = 0;
    let ports = 0;
    for (const [i, p] of NUMERIC.entries()) {
      for (let k = 0; k < 6; k++) {
        const n = [0, 1, 22, 65535, 65536, 2 ** 40, Math.floor(rand() * 2 ** 20)][Math.floor(rand() * 7)] ?? 0;
        const raw = basePage();
        plant(raw, p.field.path, n);
        const ctx = ctxFor(i + 1);
        const r = normaliseEvidence(p.kind, raw, ctx);
        if (!r.ok) continue;
        const json = seal(projectRecordModel(r.record, ctx.handles)).json;
        const payload = JSON.parse(json) as unknown;
        expect(numbersIn(payload), `${p.kind} ${p.field.path} ${n}`).toEqual([]);
        expect(recordWall(json, p.kind, ctx.handles, r.record.eid), `${p.kind} ${p.field.path}`).toBeNull();
        if (/port$/i.test(p.field.path)) {
          ports += 1;
          expect(json, p.field.path).toMatch(/"port_class":"[a-z0-9_]+"/);
        }
        checked += 1;
      }
    }
    expect(checked).toBeGreaterThan(100);
    expect(ports).toBeGreaterThan(0);
  });

  it("sorts every list, so the estate's order of actions, tags and resources is not sealed", () => {
    const rand = seededRng(31);
    const lists = plantables((f) => f.from === undefined && f.path.includes("[]") && isWritable(f));
    let checked = 0;
    for (const [i, p] of lists.entries()) {
      const values = Array.from({ length: 5 }, (_, j) => `probe-${j}-${Math.floor(rand() * 1e6)}`);
      const pages = [values, [...values].reverse()].map((vs) => {
        const raw = basePage();
        const head = p.field.path.slice(0, p.field.path.indexOf("[]"));
        const tail = p.field.path.slice(p.field.path.indexOf("[]") + 2).replace(/^\./, "");
        plant(
          raw,
          head,
          vs.map((v) => {
            if (tail === "") return v;
            const o: Record<string, unknown> = {};
            plant(o, tail, v);
            return o;
          }),
        );
        return raw;
      });
      const sealed = pages.map((raw) => {
        const ctx = ctxFor(i + 1);
        const r = normaliseEvidence(p.kind, raw, ctx);
        return r.ok ? JSON.parse(seal(projectRecordModel(r.record, ctx.handles)).json) : null;
      });
      if (sealed[0] === null || sealed[1] === null) continue;
      expect(unsortedIn(sealed[0]), `${p.kind} ${p.field.path}`).toEqual([]);
      expect(unsortedIn(sealed[1]), `${p.kind} ${p.field.path}`).toEqual([]);
      checked += 1;
    }
    expect(checked).toBeGreaterThan(20);
  });
});
