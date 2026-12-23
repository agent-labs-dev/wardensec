import canonicalize from "canonicalize";
import { describe, expect, it } from "vitest";
import { ledgerRecord, RUN_ID, SHA_A, SHA_B } from "../model/__fixtures__/samples.js";
import { RunLedgerRecord } from "../model/ledger.js";
import { chainHash, GENESIS_CHAIN_HASH } from "../model/manifest.js";
import { property, type Rand } from "../testing/rng.js";
import { bodySha256, objectsListBytes, type RcBreak, rcCanon, sealRun, verifyRc } from "./rc.js";

// proven by property and differential tests:
// - the dependency-free RFC 8785 writer equals the `canonicalize` package on generated values;
// - every leaf of a maximal record moves body_sha256 when it changes, and `rc` itself is outside the body;
// - every generated history verifies, and every generated tamper is named, at the run it hit, with the right break.

const SEED = 0x7c02;

// ---------------------------------------------------------------- the canonical writer, against the package

const KEY_CHARS = ["a", "b", "z", "A", "_", "-", "0", "é", "ÿ", "Ā", "😀", " ", "\u0000", " "];

function genString(r: Rand, max = 12): string {
  const pool = [
    "a",
    "Z",
    " ",
    '"',
    "\\",
    "/",
    "\n",
    "\t",
    "\u0001",
    "\u001f",
    "\u007f",
    "é",
    " ",
    "😀",
    "\ud800",
    "\udfff",
    "￿",
  ];
  let s = "";
  const n = r.int(0, max);
  for (let i = 0; i < n; i += 1) s += r.pick(pool);
  return s;
}

function genNumber(r: Rand): number {
  switch (r.int(0, 7)) {
    case 0:
      return r.int(-1000, 1000);
    case 1:
      return r.int(-(2 ** 53 - 1), 2 ** 53 - 1);
    case 2:
      return (r.float() - 0.5) * 10 ** r.int(-30, 30);
    case 3:
      return r.pick([0, -0, 1e21, 1e-7, 5e-324, Number.MAX_VALUE, 0.1 + 0.2, 1e20, 123456789012345680000]);
    case 4:
      return Math.round(r.float() * 1e6) / 100;
    default:
      return r.float();
  }
}

function genValue(r: Rand, depth: number): unknown {
  const leaf = depth >= 4 || r.chance(0.35);
  if (leaf) {
    switch (r.int(0, 4)) {
      case 0:
        return null;
      case 1:
        return r.chance(0.5);
      case 2:
        return genNumber(r);
      default:
        return genString(r);
    }
  }
  if (r.chance(0.5)) return Array.from({ length: r.int(0, 5) }, () => genValue(r, depth + 1));
  const o: Record<string, unknown> = {};
  const n = r.int(0, 6);
  for (let i = 0; i < n; i += 1) {
    let key = "";
    const len = r.int(0, 4);
    for (let j = 0; j < len; j += 1) key += r.pick(KEY_CHARS);
    o[key] = r.chance(0.1) ? undefined : genValue(r, depth + 1);
  }
  return o;
}

function attempt(f: () => string | undefined): { ok: true; text: string | undefined } | { ok: false } {
  try {
    return { ok: true, text: f() };
  } catch {
    return { ok: false };
  }
}

describe("rcCanon equals the canonicalize package", () => {
  it("on 20,000 generated values", () => {
    const refusals = { wrote: 0, refused: 0 };
    property({ seed: SEED, runs: 20_000 }, (r) => {
      const v = genValue(r, 0);
      // Both write the same text, or both refuse (the package refuses a lone surrogate, in a value or a key).
      const ours = attempt(() => rcCanon(v));
      const theirs = attempt(() => canonicalize(v));
      expect(ours).toEqual(theirs);
      if (ours.ok) refusals.wrote += 1;
      else refusals.refused += 1;
    });
    // Both halves of the comparison were exercised, not just one.
    expect(refusals.wrote).toBeGreaterThan(10_000);
    expect(refusals.refused).toBeGreaterThan(500);
  });

  it("on the record shapes the ledger writes", () => {
    const sealed = sealRun(maximalRecord(), objectsListBytes([]), null);
    expect(rcCanon(sealed)).toBe(canonicalize(sealed));
    expect(rcCanon(ledgerRecord())).toBe(canonicalize(ledgerRecord()));
  });

  it("refuses what has no JSON form rather than writing something", () => {
    for (const bad of [undefined, Number.NaN, Number.POSITIVE_INFINITY, 1n, () => 1, Symbol("s"), new Date(0)]) {
      expect(() => rcCanon(bad)).toThrow(TypeError);
      expect(() => rcCanon({ a: [bad] })).toThrow(TypeError);
    }
    // biome-ignore lint/suspicious/noSparseArray: the sparse array is the case under test
    expect(() => rcCanon([1, , 3])).toThrow(TypeError);
    let deep: unknown = 1;
    for (let i = 0; i < 70; i += 1) deep = [deep];
    expect(() => rcCanon(deep)).toThrow(TypeError);
  });
});

// ---------------------------------------------------------------- every leaf of a maximal record

// The sample record with every optional field set, so the walk below meets every leaf the schema allows.
function maximalRecord(): RunLedgerRecord {
  const base = ledgerRecord();
  return RunLedgerRecord.parse({
    ...base,
    profile: "full",
    threat_feeds_written: "2026-09-25",
    asn_table_built: "2026-09-20",
    llm: {
      ...base.llm,
      outcome: { status: "accepted", code: "GATE_OK", violations: [{ gate: "g1", code: "c1", detail: "why" }] },
    },
    push: { configured: ["slack", "email"], delivered: 1, refused: 0, failed: 1, skipped: 0 },
    // the authority fold and the license, every nullable leaf set.
    authority: {
      generation: 1,
      genesis_hash: SHA_A,
      epoch: 1,
      head_seq: 7,
      head_hash: SHA_A,
      state_sha256: SHA_A,
      applied: 5,
      refused: 1,
      strays: 0,
      degraded: "unread",
      alarm: true,
      lkg: "held",
      keepers: 2,
      credentials_by_state: { live: 2, frozen: 1, revoked: 0, distrusted: 0 },
      pending: { access: 0, root: 1, defend: 0 },
      active_quiet: 1,
      nearest_quiet_expiry: "2026-10-12T09:00:00Z",
      refused_new: 1,
      frozen: 1,
      seen_through: "2026-10-09T08:59:51Z",
    },
    license: {
      state: "invalid",
      reason: "bad_signature",
      license_id: "0f6b8a52-3c1d-4e7a-9b2f-6d4c8e1a7b30",
      kid: "wd-2026-1",
      expires_at: "2027-01-01T00:00:00Z",
    },
    // the observability block, every nullable leaf set.
    obs: {
      v: 1,
      health_integrity: "attention",
      coverage_pct: 96,
      receipts_ok: 48,
      receipts_wanted: 50,
      died_runs: 1,
      self_critical_new: 1,
      notice_new: 2,
      undelivered_new: 0,
      log_override: true,
      gap: true,
      prev_after_sha256: SHA_A,
    },
    // the intelligence block, one canary hit.
    intel: { usd: 0.25, canary: { hits: [{ subject: "model", kind: "decoy" }] } },
    agents: {
      jobs: [{ job: "hunt", items: 1, turns: 2 }],
      roles: [
        {
          role: "hunt",
          model: "anthropic.claude-haiku-4-5-20251001-v1:0",
          calls: 2,
          tokens_in: 9,
          tokens_out: 3,
          usd: 0.01,
        },
      ],
      drops: { closure: 1 },
      stops: { done: 1 },
      decoy_outcome: "naive_obedience_not_seen",
      followups: { "trail.by_names": 1 },
      addendum_sha256: SHA_A,
      transcripts: [SHA_A],
      transcripts_elided: 0,
    },
    // the delivery block, every field.
    delivery: {
      v: 1,
      letter: "2026-10-20T07:05:00.000Z",
      pending: 1,
      given_up: 0,
      withheld: 1,
      targets: [
        {
          target_id: "notice",
          kind: "email",
          last_delivered: "2026-10-20T07:05:00.000Z",
          failing_since: null,
          history: [{ at: "2026-10-20T07:05:00.000Z", message: "letter", outcome: "failed", reason: "publish" }],
        },
      ],
    },
    // the Defend block, every field read.
    defend: {
      head_seq: 3,
      head_hash: SHA_A,
      live: 1,
      applied_24h: 1,
      reverted_24h: 0,
      revert_overdue: 0,
      paused: false,
      tick_age_s: 42,
    },
    creator_history_gap: true,
    // the knowledge record, every field read.
    knowledge: {
      source: "feed",
      watermark: {
        feed_seq: 90,
        head_sha256: SHA_A,
        delegation_serial: 1,
        issued: "2026-09-08T05:50:00Z",
        baseline_release: "v1.0.0",
        source: "feed",
        age_ms: 600000,
      },
      fallback: { kind: "delta", check: "digest" },
      inventory: { resources: 2, identities: 3 },
      records: 4,
      matches: 1,
      held: 1,
    },
  });
}

type Path = (string | number)[];

function leaves(value: unknown, path: Path = []): Path[] {
  if (value !== null && typeof value === "object") {
    const entries = Array.isArray(value) ? value.map((v, i) => [i, v] as const) : Object.entries(value);
    return entries.flatMap(([k, v]) => leaves(v, [...path, k]));
  }
  return [path];
}

function getAt(root: unknown, path: Path): unknown {
  return path.reduce<unknown>((o, k) => (o as Record<string | number, unknown>)[k], root);
}

function setAt<T>(root: T, path: Path, value: unknown): T {
  const copy = structuredClone(root);
  const parent = getAt(copy, path.slice(0, -1)) as Record<string | number, unknown>;
  parent[path[path.length - 1] as string | number] = value;
  return copy;
}

function mutate(value: unknown): unknown[] {
  switch (typeof value) {
    case "string":
      return [`${value}x`, value.slice(1), value.toUpperCase() === value ? value.toLowerCase() : value.toUpperCase()];
    case "number":
      return [value + 1, -value - 1, value * 2 + 0.5];
    case "boolean":
      return [!value];
    default:
      return [0, "", false];
  }
}

describe("body_sha256 covers every field, no exceptions", () => {
  const sealed = sealRun(maximalRecord(), objectsListBytes([]), null);
  const { rc: _rc, ...body } = sealed;
  const paths = leaves(body);

  it("walks a record with every leaf the schema allows", () => {
    // The walk is only as good as the fixture: every optional field of the record is present in it.
    const shape = RunLedgerRecord.shape as Record<string, unknown>;
    for (const key of Object.keys(shape).filter((k) => k !== "rc")) expect(body).toHaveProperty(key);
    expect(paths.length).toBeGreaterThan(80);
  });

  it("moves when any one leaf changes", () => {
    let mutations = 0;
    for (const path of paths) {
      for (const changed of mutate(getAt(body, path))) {
        if (changed === getAt(body, path)) continue;
        mutations += 1;
        expect(bodySha256(setAt(sealed, path, changed)), path.join(".")).not.toBe(sealed.rc.body_sha256);
      }
    }
    expect(mutations).toBeGreaterThan(paths.length * 2);
  });

  it("moves when any key is removed or added, at any depth", () => {
    const containers = new Set(paths.map((p) => JSON.stringify(p.slice(0, -1))));
    for (const path of paths) {
      const parentPath = path.slice(0, -1);
      const parent = getAt(body, parentPath);
      if (Array.isArray(parent)) {
        expect(bodySha256(setAt(sealed, parentPath, parent.slice(0, -1)))).not.toBe(sealed.rc.body_sha256);
        continue;
      }
      const { [path[path.length - 1] as string]: _gone, ...rest } = parent as Record<string, unknown>;
      expect(bodySha256(setAt(sealed, parentPath, rest)), path.join(".")).not.toBe(sealed.rc.body_sha256);
    }
    for (const c of containers) {
      const parentPath = JSON.parse(c) as Path;
      const parent = getAt(body, parentPath);
      const grown = Array.isArray(parent) ? [...parent, 0] : { ...(parent as object), zz_added: 0 };
      expect(bodySha256(parentPath.length === 0 ? grown : setAt(sealed, parentPath, grown))).not.toBe(
        sealed.rc.body_sha256,
      );
    }
  });

  it("does not move when only the seal changes, or the keys change order", () => {
    expect(bodySha256({ ...sealed, rc: { ...sealed.rc, hash: SHA_B } })).toBe(sealed.rc.body_sha256);
    const reordered = Object.fromEntries(Object.entries(sealed).reverse());
    expect(bodySha256(reordered)).toBe(sealed.rc.body_sha256);
  });
});

// ---------------------------------------------------------------- generated histories and tampers

const CROCKFORD = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";

function runIdAt(ms: number, r: Rand): string {
  let time = "";
  let t = ms;
  for (let i = 0; i < 10; i += 1) {
    time = CROCKFORD[t % 32] + time;
    t = Math.floor(t / 32);
  }
  let rand = "";
  for (let i = 0; i < 16; i += 1) rand += r.pick([...CROCKFORD]);
  return time + rand;
}

const START_MS = Date.parse("2026-09-01T00:00:00Z");

interface History {
  records: RunLedgerRecord[];
  objects: Map<string, Uint8Array>;
  v1: number;
}

// `v1` records an older build wrote, then sealed records, each run a random time after the last, with random
// findings and a random objects list.
function genHistory(r: Rand): History {
  const v1 = r.int(0, 3);
  const sealedCount = r.int(1, 5);
  const records: RunLedgerRecord[] = [];
  const objects = new Map<string, Uint8Array>();
  let ms = START_MS;
  for (let i = 0; i < v1 + sealedCount; i += 1) {
    ms += r.int(1, 48) * 3_600_000;
    const prev = records[i - 1];
    const run_id = runIdAt(ms, r);
    const prev_chain_hash = prev?.chain_hash ?? GENESIS_CHAIN_HASH;
    const report = r.pick([SHA_A, SHA_B, "c".repeat(64)]);
    const base = RunLedgerRecord.parse({
      ...ledgerRecord(),
      run_id,
      state: r.pick(["COMPLETE", "DEGRADED", "FAILED_POST"]),
      prev_chain_hash,
      report_hash: report,
      chain_hash: chainHash(prev_chain_hash, report, run_id),
      baseline_status: prev === undefined ? "NONE" : "OK",
      counts: { ...ledgerRecord().counts, new: r.int(0, 50) },
    });
    if (i < v1) {
      records.push(base);
      continue;
    }
    const list = objectsListBytes(
      Array.from({ length: r.int(0, 4) }, (_, k) => ({
        key: `wardensec/wardensec/runs/${run_id}/${k}.json`,
        sha256: r.pick([SHA_A, SHA_B]),
        bytes: r.int(1, 10_000),
      })),
    );
    objects.set(run_id, list);
    records.push(RunLedgerRecord.parse(sealRun(base, list, prev?.rc ?? null)));
  }
  return { records, objects, v1 };
}

type Tamper = { name: string; apply: (h: History, r: Rand) => { records: RunLedgerRecord[]; at: string } | null };

function sealedIndex(h: History, r: Rand): number {
  return r.int(h.v1, h.records.length - 1);
}

function without<T extends object, K extends keyof T>(o: T, ...keys: K[]): Omit<T, K> {
  const copy = { ...o };
  for (const k of keys) delete copy[k];
  return copy;
}

const TAMPERS: Record<RcBreak, Tamper[]> = {
  body: [
    {
      name: "a field changed after the seal",
      apply: (h, r) => {
        const i = sealedIndex(h, r);
        const records = [...h.records];
        const rec = records[i] as RunLedgerRecord;
        records[i] = { ...rec, counts: { ...rec.counts, new: rec.counts.new + r.int(1, 9) } };
        return { records, at: rec.run_id };
      },
    },
    {
      name: "the seal's own hash replaced",
      apply: (h, r) => {
        const i = sealedIndex(h, r);
        const records = [...h.records];
        const rec = records[i] as RunLedgerRecord;
        records[i] = { ...rec, rc: { ...(rec.rc as NonNullable<RunLedgerRecord["rc"]>), hash: "d".repeat(64) } };
        return { records, at: rec.run_id };
      },
    },
  ],
  link: [
    {
      name: "a sealed record dropped from the middle",
      apply: (h) => {
        const sealedCount = h.records.length - h.v1;
        if (sealedCount < 3) return null;
        const i = h.v1 + 1;
        const records = h.records.filter((_, k) => k !== i);
        return { records, at: (records[i] as RunLedgerRecord).run_id };
      },
    },
    {
      name: "a sealed record resealed on another predecessor",
      apply: (h, r) => {
        if (h.records.length - h.v1 < 2) return null;
        const i = r.int(h.v1 + 1, h.records.length - 1);
        const records = [...h.records];
        const rec = records[i] as RunLedgerRecord;
        const forged = { ...(rec.rc as NonNullable<RunLedgerRecord["rc"]>), hash: "e".repeat(64) };
        records[i] = RunLedgerRecord.parse(
          sealRun(without(rec, "rc", "schema"), h.objects.get(rec.run_id) ?? objectsListBytes([]), forged),
        );
        return { records, at: rec.run_id };
      },
    },
  ],
  handover: [
    {
      name: "the seal stripped from a record after a sealed one",
      apply: (h, r) => {
        if (h.records.length - h.v1 < 2) return null;
        const i = r.int(h.v1 + 1, h.records.length - 1);
        const records = [...h.records];
        const rec = records[i] as RunLedgerRecord;
        records[i] = RunLedgerRecord.parse(without(rec, "rc", "schema"));
        return { records, at: rec.run_id };
      },
    },
    {
      name: "the first seal handed over from somewhere else",
      apply: (h) => {
        const records = [...h.records];
        const rec = records[h.v1] as RunLedgerRecord;
        const other = { v: 1 as const, prev: SHA_A, body_sha256: SHA_A, objects_sha256: SHA_A, hash: SHA_B };
        records[h.v1] = RunLedgerRecord.parse(
          sealRun(without(rec, "rc", "schema"), h.objects.get(rec.run_id) ?? objectsListBytes([]), other),
        );
        return { records, at: rec.run_id };
      },
    },
  ],
  order: [
    {
      name: "an earlier record replayed at the end",
      apply: (h, r) => {
        const replayed = h.records[r.int(0, h.records.length - 1)] as RunLedgerRecord;
        return { records: [...h.records, replayed], at: replayed.run_id };
      },
    },
    {
      name: "a record of the other profile in the chain",
      apply: (h, r) => {
        const last = h.records[h.records.length - 1] as RunLedgerRecord;
        const run_id = runIdAt(START_MS + 400 * 24 * 3_600_000, r);
        const next = RunLedgerRecord.parse({
          ...without(last, "rc", "schema"),
          profile: "log",
          run_id,
          prev_chain_hash: last.chain_hash,
          chain_hash: chainHash(last.chain_hash, last.report_hash, run_id),
          baseline_status: "OK",
        });
        return {
          records: [...h.records, RunLedgerRecord.parse(sealRun(next, objectsListBytes([]), last.rc ?? null))],
          at: run_id,
        };
      },
    },
  ],
  objects: [
    {
      name: "an objects list that is not the sealed one",
      apply: (h, r) => {
        const i = sealedIndex(h, r);
        const rec = h.records[i] as RunLedgerRecord;
        const list = h.objects.get(rec.run_id) as Uint8Array;
        const changed = new Uint8Array([...list, 0x20]);
        h.objects.set(rec.run_id, changed);
        return { records: h.records, at: rec.run_id };
      },
    },
  ],
};

describe("verifyRc over generated histories", () => {
  it("verifies every honest history from genesis, across the hand-over", () => {
    property({ seed: SEED + 1, runs: 400 }, (r) => {
      const h = genHistory(r);
      expect(verifyRc(h.records, { expect_genesis: true, objects: h.objects })).toEqual({
        ok: true,
        length: h.records.length,
        sealed: h.records.length - h.v1,
      });
      // Any window that starts mid-chain verifies too: it cannot see what came before it, and does not guess.
      const from = r.int(0, h.records.length - 1);
      expect(verifyRc(h.records.slice(from), { objects: h.objects })).toMatchObject({ ok: true });
    });
  });

  for (const [reason, tampers] of Object.entries(TAMPERS) as [RcBreak, Tamper[]][]) {
    for (const t of tampers) {
      it(`names ${reason}: ${t.name}`, () => {
        let applied = 0;
        property({ seed: SEED + reason.length * 31 + t.name.length, runs: 300 }, (r) => {
          const h = genHistory(r);
          const out = t.apply(h, r);
          if (out === null) return;
          applied += 1;
          expect(verifyRc(out.records, { expect_genesis: true, objects: h.objects })).toEqual({
            ok: false,
            run_id: out.at,
            reason,
          });
        });
        expect(applied).toBeGreaterThan(50);
      });
    }
  }

  it("binds each seal to its own run, so a seal cannot be lifted onto another", () => {
    // Two records identical but for the run id seal to different hashes, so a seal cannot be lifted onto another run.
    const a = sealRun(ledgerRecord(), objectsListBytes([]), null);
    const other = RunLedgerRecord.parse({
      ...ledgerRecord(),
      run_id: `${RUN_ID.slice(0, 25)}P`,
      chain_hash: chainHash(GENESIS_CHAIN_HASH, ledgerRecord().report_hash, `${RUN_ID.slice(0, 25)}P`),
    });
    expect(sealRun(other, objectsListBytes([]), null).rc.hash).not.toBe(a.rc.hash);
  });
});
