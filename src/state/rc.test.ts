import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import ts from "typescript";
import { describe, expect, it } from "vitest";
import { makeEstate } from "../config/__fixtures__/estate.js";
import { loadConfig, NEEDS_RUN } from "../config/load.js";
import { createObsLogger } from "../log.js";
import { ledgerRecord, RUN_ID, SHA_A, SHA_B } from "../model/__fixtures__/samples.js";
import { RunLedgerRecord } from "../model/ledger.js";
import { chainHash, GENESIS_CHAIN_HASH, stateKeys } from "../model/manifest.js";
import {
  DAY_MS,
  deterministicRandom,
  ENV,
  ESTATE_CONFIG_YAML,
  type Estate,
  installAwsMocks,
  makeOfflineEstate,
} from "../run/__fixtures__/estate.js";
import { runLifecycle } from "../run/lifecycle.js";
import { buildStages } from "../run/stages.js";
import { ledgerFor } from "./__fixtures__/fakes.js";
import { canonicalJson, verifyChain } from "./chain.js";
import { bodySha256, handoverPrev, objectsListBytes, RC_SCHEMA, rcCanon, rcHash, sealRun, verifyRc } from "./rc.js";

// the record chain `rc` and `schema`. The hashes are pinned as vectors here, computed a second way from raw bytes, so
// the dependency-free record reader the Witness carries can be held to the same numbers.

const ZERO = "0".repeat(64);
const EMPTY_LIST = objectsListBytes([]);

function rawSha(...parts: (string | number[])[]): string {
  const h = createHash("sha256");
  for (const p of parts) h.update(typeof p === "string" ? Buffer.from(p, "utf8") : Buffer.from(p));
  return h.digest("hex");
}

// A run id `step` days after the sample run, same profile and instance.
function laterRunId(step: number): string {
  const CROCKFORD = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
  let ms = 0;
  for (const ch of RUN_ID.slice(0, 10)) ms = ms * 32 + CROCKFORD.indexOf(ch);
  ms += step * DAY_MS;
  let time = "";
  for (let i = 0; i < 10; i += 1) {
    time = CROCKFORD[ms % 32] + time;
    ms = Math.floor(ms / 32);
  }
  return `${time}${RUN_ID.slice(10)}`;
}

// A v1 record that follows `prev` (or genesis), as today's builder writes it.
function v1After(prev: RunLedgerRecord | null, step: number, report = SHA_B): RunLedgerRecord {
  const run_id = laterRunId(step);
  const prev_chain_hash = prev?.chain_hash ?? GENESIS_CHAIN_HASH;
  return RunLedgerRecord.parse({
    ...ledgerRecord(),
    run_id,
    prev_chain_hash,
    report_hash: report,
    chain_hash: chainHash(prev_chain_hash, report, run_id),
    baseline_status: prev === null ? "NONE" : "OK",
  });
}

function sealedAfter(prev: RunLedgerRecord | null, step: number, objects = EMPTY_LIST): RunLedgerRecord {
  return RunLedgerRecord.parse(sealRun(v1After(prev, step), objects, prev?.rc ?? null));
}

describe("the hash vectors", () => {
  it("hands over from a chain hash with the tag, a NUL and the hex text", () => {
    expect(handoverPrev(GENESIS_CHAIN_HASH)).toBe(rawSha("wardensec.rc.handover.v1", [0], GENESIS_CHAIN_HASH));
    expect(handoverPrev(GENESIS_CHAIN_HASH)).toBe("e39c977084e88c453fc5ebb8d73250351986f716cee3be376f0258c042f33213");
    expect(handoverPrev(SHA_A)).toBe(rawSha("wardensec.rc.handover.v1", [0], SHA_A));
  });

  it("joins prev, body and objects with NULs under the rc tag", () => {
    expect(rcHash(SHA_A, SHA_B, ZERO)).toBe(rawSha("wardensec.rc.v1", [0], SHA_A, [0], SHA_B, [0], ZERO));
    expect(rcHash(ZERO, ZERO, ZERO)).toBe("5afaec9dde811361dd258aa81ea6e095a3350cdacc19f49fde4e59ad4ad77507");
    // Each part has its own place: moving a value from one part to another moves the hash.
    expect(rcHash(SHA_A, SHA_B, ZERO)).not.toBe(rcHash(SHA_B, SHA_A, ZERO));
    expect(rcHash(SHA_A, ZERO, SHA_B)).not.toBe(rcHash(SHA_A, SHA_B, ZERO));
  });

  it("writes the objects list as the RFC 8785 list sorted by key, and refuses a key listed twice", () => {
    expect(new TextDecoder().decode(EMPTY_LIST)).toBe("[]");
    const list = objectsListBytes([
      { key: "wardensec/wardensec/runs/b.json", sha256: SHA_B, bytes: 20 },
      { key: "wardensec/wardensec/runs/a.json", sha256: SHA_A, bytes: 10 },
    ]);
    expect(new TextDecoder().decode(list)).toBe(
      `[{"bytes":10,"key":"wardensec/wardensec/runs/a.json","sha256":"${SHA_A}"},` +
        `{"bytes":20,"key":"wardensec/wardensec/runs/b.json","sha256":"${SHA_B}"}]`,
    );
    expect(() =>
      objectsListBytes([
        { key: "k", sha256: SHA_A, bytes: 1 },
        { key: "k", sha256: SHA_B, bytes: 1 },
      ]),
    ).toThrow(/twice/);
  });

  it("covers the record's canonical bytes with rc left out and schema in", () => {
    const sealed = sealRun(ledgerRecord(), EMPTY_LIST, null);
    const { rc: _rc, ...body } = sealed;
    expect(sealed.rc.body_sha256).toBe(rawSha(canonicalJson(body)));
    expect(rcCanon(body)).toBe(canonicalJson(body));
    expect(body.schema).toBe(2);
  });
});

describe("sealRun", () => {
  it("seals a first record by handing over from its own prev_chain_hash", () => {
    const sealed = sealRun(ledgerRecord(), EMPTY_LIST, null);
    expect(sealed.schema).toBe(RC_SCHEMA);
    expect(sealed.rc.v).toBe(1);
    expect(sealed.rc.prev).toBe(handoverPrev(GENESIS_CHAIN_HASH));
    expect(sealed.rc.objects_sha256).toBe(rawSha("[]"));
    expect(sealed.rc.hash).toBe(rcHash(sealed.rc.prev, sealed.rc.body_sha256, sealed.rc.objects_sha256));
    // The chain the record already carried is untouched.
    expect(sealed.chain_hash).toBe(ledgerRecord().chain_hash);
    expect(sealed.prev_chain_hash).toBe(ledgerRecord().prev_chain_hash);
  });

  it("links to the previous seal when there is one", () => {
    const first = sealedAfter(null, 0);
    const second = sealRun(v1After(first, 1), EMPTY_LIST, first.rc ?? null);
    expect(second.rc.prev).toBe(first.rc?.hash);
  });

  it("is a record the schema reads back unchanged, and writes the same bytes the ledger writes", () => {
    const sealed = sealRun(ledgerRecord(), EMPTY_LIST, null);
    const parsed = RunLedgerRecord.parse(sealed);
    expect(parsed).toEqual(sealed);
    expect(canonicalJson(parsed)).toBe(canonicalJson(sealed));
    expect(bodySha256(parsed)).toBe(sealed.rc.body_sha256);
  });

  it("refuses a record that is already sealed or already names a schema", () => {
    const sealed = sealRun(ledgerRecord(), EMPTY_LIST, null);
    expect(() => sealRun(sealed, EMPTY_LIST, null)).toThrow(/already sealed/);
    expect(() => sealRun({ ...ledgerRecord(), schema: 2 }, EMPTY_LIST, null)).toThrow(/already sealed/);
  });

  it("does not depend on the order of the record's keys", () => {
    const record = ledgerRecord();
    const reversed = Object.fromEntries(Object.entries(record).reverse()) as typeof record;
    expect(sealRun(reversed, EMPTY_LIST, null).rc).toEqual(sealRun(record, EMPTY_LIST, null).rc);
  });
});

describe("the schema", () => {
  it("reads schema and rc only together", () => {
    const sealed = sealRun(ledgerRecord(), EMPTY_LIST, null);
    const { schema: _s, ...noSchema } = sealed;
    const { rc: _r, ...noRc } = sealed;
    expect(RunLedgerRecord.safeParse(sealed).success).toBe(true);
    expect(RunLedgerRecord.safeParse(noSchema).success).toBe(false);
    expect(RunLedgerRecord.safeParse(noRc).success).toBe(false);
    expect(RunLedgerRecord.safeParse({ ...ledgerRecord(), schema: 1 }).success).toBe(false);
    expect(RunLedgerRecord.safeParse({ ...sealed, schema: 3 }).success).toBe(false);
    expect(RunLedgerRecord.safeParse({ ...sealed, rc: { ...sealed.rc, v: 2 } }).success).toBe(false);
    expect(RunLedgerRecord.safeParse({ ...sealed, rc: { ...sealed.rc, extra: 1 } }).success).toBe(false);
    expect(RunLedgerRecord.safeParse({ ...sealed, rc: { ...sealed.rc, hash: "X" } }).success).toBe(false);
  });

  it("still reads a sealed record whose seal does not hold, so a rewrite stays a rewrite", () => {
    const sealed = sealRun(ledgerRecord(), EMPTY_LIST, null);
    const forged = { ...sealed, digest_sha256: SHA_B };
    expect(RunLedgerRecord.safeParse(forged).success).toBe(true);
    expect(verifyRc([RunLedgerRecord.parse(forged)])).toEqual({ ok: false, run_id: RUN_ID, reason: "body" });
  });
});

describe("every committed v1 record is unchanged", () => {
  const v1Fixtures: [string, RunLedgerRecord][] = [
    ["model samples", ledgerRecord()],
    ["state fakes", ledgerFor(RUN_ID, SHA_A, { baseline_status: "OK" })],
    ["a continued record", v1After(v1After(null, 0), 1)],
  ];

  it.each(v1Fixtures)("%s parses to the same value and the same bytes, with no seal and an intact chain", (_n, r) => {
    const parsed = RunLedgerRecord.parse(r);
    expect(parsed).toEqual(r);
    expect(canonicalJson(parsed)).toBe(canonicalJson(r));
    expect(parsed.schema).toBeUndefined();
    expect(parsed.rc).toBeUndefined();
    expect(parsed.chain_hash).toBe(chainHash(parsed.prev_chain_hash, parsed.report_hash, parsed.run_id));
    expect(verifyRc([parsed])).toEqual({ ok: true, length: 1, sealed: 0 });
  });

  it("walks a v1 history into a sealed one, and both chains verify across the hand-over", () => {
    const a = v1After(null, 0);
    const b = v1After(a, 1);
    const c = sealedAfter(b, 2);
    const d = sealedAfter(c, 3);
    expect(c.rc?.prev).toBe(handoverPrev(b.chain_hash));
    expect(verifyRc([a, b, c, d], { expect_genesis: true })).toEqual({ ok: true, length: 4, sealed: 2 });
    expect(verifyChain([a, b, c, d], { expect_genesis: true })).toEqual({ ok: true, length: 4 });
  });
});

describe("verifyRc names each break", () => {
  const a = sealedAfter(null, 0);
  const b = sealedAfter(a, 1);
  const c = sealedAfter(b, 2);

  it("passes an honest chain", () => {
    expect(verifyRc([a, b, c], { expect_genesis: true })).toEqual({ ok: true, length: 3, sealed: 3 });
    expect(verifyRc([])).toEqual({ ok: true, length: 0, sealed: 0 });
  });

  it("body: any field changed after the seal, or a seal whose hash does not add up", () => {
    expect(verifyRc([a, { ...b, state: "DEGRADED" }, c])).toEqual({ ok: false, run_id: b.run_id, reason: "body" });
    const bRc =
      b.rc ??
      (() => {
        throw new Error("sealed");
      })();
    expect(verifyRc([a, { ...b, rc: { ...bRc, hash: SHA_A } }, c])).toMatchObject({ run_id: b.run_id, reason: "body" });
    expect(verifyRc([a, { ...b, rc: { ...bRc, body_sha256: SHA_A } }])).toMatchObject({ reason: "body" });
    expect(verifyRc([a, { ...b, schema: undefined }])).toMatchObject({ run_id: b.run_id, reason: "body" });
  });

  it("link: a resealed record that does not follow its predecessor's seal", () => {
    // b re-sealed as if it followed a record nobody has: its own seal holds, its link does not.
    const { rc: _rc, schema: _s, ...bare } = b;
    const resealed = RunLedgerRecord.parse(
      sealRun(bare, EMPTY_LIST, { ...(a.rc as NonNullable<typeof a.rc>), hash: SHA_A }),
    );
    expect(verifyRc([a, resealed, c])).toEqual({ ok: false, run_id: b.run_id, reason: "link" });
    // Dropping a record breaks the link of the one after it.
    expect(verifyRc([a, c])).toEqual({ ok: false, run_id: c.run_id, reason: "link" });
    // A second hand-over in the middle of a sealed chain is a link break, not a fresh start.
    const restarted = RunLedgerRecord.parse(sealRun(bare, EMPTY_LIST, null));
    expect(verifyRc([a, restarted])).toEqual({ ok: false, run_id: b.run_id, reason: "link" });
  });

  it("handover: a downgrade after a seal, a hand-over from the wrong record, a sealed first run off genesis", () => {
    const { rc: _rc, schema: _s, ...stripped } = b;
    expect(verifyRc([a, stripped, c])).toEqual({ ok: false, run_id: b.run_id, reason: "handover" });

    const v1 = v1After(null, 0);
    const wrong = RunLedgerRecord.parse(sealRun(v1After(v1, 1), EMPTY_LIST, { ...(a.rc as NonNullable<typeof a.rc>) }));
    expect(verifyRc([v1, wrong])).toEqual({ ok: false, run_id: wrong.run_id, reason: "handover" });

    // A hand-over anchored to a chain hash that is not its predecessor's.
    const other = v1After(null, 0, SHA_A);
    const anchored = sealedAfter(other, 1);
    expect(verifyRc([v1, anchored])).toEqual({ ok: false, run_id: anchored.run_id, reason: "handover" });

    // Only a window that starts at the first run ever can say the first seal must hand over from genesis.
    expect(verifyRc([b, c])).toEqual({ ok: true, length: 2, sealed: 2 });
    expect(verifyRc([b, c], { expect_genesis: true })).toEqual({ ok: false, run_id: b.run_id, reason: "handover" });

    // A history whose older v1 records were deleted: the first record left is a seal that hands over correctly, but
    // from a chain hash that is not genesis. Its hand-over alone is consistent, so only the genesis half catches it.
    const truncated = sealedAfter(v1After(null, 0, SHA_A), 1);
    expect(truncated.rc?.prev).toBe(handoverPrev(truncated.prev_chain_hash));
    expect(verifyRc([truncated])).toEqual({ ok: true, length: 1, sealed: 1 });
    expect(verifyRc([truncated], { expect_genesis: true })).toEqual({
      ok: false,
      run_id: truncated.run_id,
      reason: "handover",
    });
  });

  it("order: run ids that do not ascend, and a record of another profile", () => {
    expect(verifyRc([b, a])).toEqual({ ok: false, run_id: a.run_id, reason: "order" });
    expect(verifyRc([a, b, c, b])).toEqual({ ok: false, run_id: b.run_id, reason: "order" });
    expect(verifyRc([a, a])).toEqual({ ok: false, run_id: a.run_id, reason: "order" });
    const { rc: _rc, schema: _s, ...bare } = b;
    const logRun = RunLedgerRecord.parse(sealRun({ ...bare, profile: "log" as const }, EMPTY_LIST, a.rc ?? null));
    expect(verifyRc([a, logRun])).toEqual({ ok: false, run_id: b.run_id, reason: "order" });
  });

  it("objects: an objects list that is not the one the seal names", () => {
    const listed = objectsListBytes([{ key: "wardensec/wardensec/runs/x.json", sha256: SHA_A, bytes: 3 }]);
    const x = sealedAfter(null, 0, listed);
    expect(verifyRc([x], { objects: new Map([[x.run_id, listed]]) })).toMatchObject({ ok: true });
    expect(verifyRc([x], { objects: new Map([[x.run_id, EMPTY_LIST]]) })).toEqual({
      ok: false,
      run_id: x.run_id,
      reason: "objects",
    });
    // A run whose list the caller did not read is not judged here.
    expect(verifyRc([x], { objects: new Map() })).toMatchObject({ ok: true });
  });
});

describe("rc.ts reaches no third-party code", () => {
  it("imports only node:crypto at run time, and types from the model", () => {
    const path = fileURLToPath(new URL("./rc.ts", import.meta.url));
    const sf = ts.createSourceFile(path, readFileSync(path, "utf8"), ts.ScriptTarget.ES2022, true);
    const runtime: string[] = [];
    const types: string[] = [];
    const visit = (node: ts.Node): void => {
      if (ts.isImportDeclaration(node) && ts.isStringLiteral(node.moduleSpecifier)) {
        (node.importClause?.isTypeOnly === true ? types : runtime).push(node.moduleSpecifier.text);
      } else if (ts.isExportDeclaration(node) && node.moduleSpecifier !== undefined) {
        runtime.push("re-export");
      } else if (ts.isCallExpression(node)) {
        const callee = node.expression;
        if (callee.kind === ts.SyntaxKind.ImportKeyword || (ts.isIdentifier(callee) && callee.text === "require")) {
          runtime.push("dynamic");
        }
      }
      ts.forEachChild(node, visit);
    };
    visit(sf);
    expect(runtime).toEqual(["node:crypto"]);
    expect(types.every((t) => t.startsWith("../model/"))).toBe(true);
  });
});

describe("the call site: last in the record builder", () => {
  it("returns sealRun over the finished record literal, so no field is set after the seal", () => {
    const path = fileURLToPath(new URL("../run/steps/persist_post.ts", import.meta.url));
    const sf = ts.createSourceFile(path, readFileSync(path, "utf8"), ts.ScriptTarget.ES2022, true);
    const builders: ts.Expression[] = [];
    const visit = (node: ts.Node): void => {
      if (
        ts.isPropertyAssignment(node) &&
        ts.isIdentifier(node.name) &&
        node.name.text === "ledgerRecord" &&
        ts.isArrowFunction(node.initializer)
      ) {
        builders.push(node.initializer.body as ts.Expression);
      }
      ts.forEachChild(node, visit);
    };
    visit(sf);
    expect(builders).toHaveLength(1);
    const body = builders[0] as ts.Node;
    // An expression body (no statements that could run after the seal) whose outermost call is sealRun, possibly
    // through the schema parse that fixes defaults first.
    expect(ts.isBlock(body)).toBe(false);
    const call = body as ts.Expression;
    expect(ts.isCallExpression(call)).toBe(true);
    const callee = (call as ts.CallExpression).expression;
    expect(ts.isIdentifier(callee) && callee.text === "sealRun").toBe(true);
    const sealed = (call as ts.CallExpression).arguments[0];
    expect(sealed?.getText(sf)).toMatch(/^RunLedgerRecord\.parse\(\{/);
  });
});

describe("the call site, end to end", () => {
  const INSTANCE = "wardensec";
  const log = createObsLogger({ level: "silent" });

  async function run(estate: Estate, index: number): Promise<RunLedgerRecord> {
    installAwsMocks(estate.clock, estate.scenario);
    const paths = makeEstate({ modelsLock: null, config: ESTATE_CONFIG_YAML });
    const result = await runLifecycle({
      config: loadConfig({ paths, env: {}, needs: NEEDS_RUN }),
      log,
      env: ENV,
      paths,
      clock: estate.clock,
      random: deterministicRandom("rc"),
      ...buildStages(estate.deps(index)),
    });
    const stream = estate.group.streams.get(`${INSTANCE}/${result.run_id}`) ?? [];
    expect(stream).toHaveLength(1);
    return RunLedgerRecord.parse(JSON.parse(stream[0] ?? "null"));
  }

  it("seals every run: the first hands over from genesis, each later one links, and the S3 head is the same", async () => {
    const estate = makeOfflineEstate();
    const first = await run(estate, 1);
    estate.clock.advance(DAY_MS);
    const second = await run(estate, 2);
    estate.clock.advance(DAY_MS);
    const third = await run(estate, 3);

    expect(first.schema).toBe(2);
    expect(first.rc?.prev).toBe(handoverPrev(GENESIS_CHAIN_HASH));
    expect(second.rc?.prev).toBe(first.rc?.hash);
    expect(third.rc?.prev).toBe(second.rc?.hash);
    expect(verifyRc([first, second, third], { expect_genesis: true })).toEqual({ ok: true, length: 3, sealed: 3 });
    expect(verifyChain([first, second, third], { expect_genesis: true })).toMatchObject({ ok: true });
    expect(estate.bucket.getJson(stateKeys.ledgerHead(INSTANCE))).toEqual(third);
  }, 90_000);

  it("hands over from a v1 head: an install that ran before the seal continues without a gap", async () => {
    const estate = makeOfflineEstate();
    const first = await run(estate, 1);
    // Make the first run's record the v1 record an older build wrote, in the ledger and in the S3 head.
    const { rc: _rc, schema: _s, ...v1 } = first;
    const old = RunLedgerRecord.parse(v1);
    estate.group.streams.set(`${INSTANCE}/${first.run_id}`, [canonicalJson(old)]);
    estate.bucket.objects.set(stateKeys.ledgerHead(INSTANCE), new Uint8Array(Buffer.from(canonicalJson(old), "utf8")));
    estate.clock.advance(DAY_MS);
    const second = await run(estate, 2);
    expect(second.prev_chain_hash).toBe(old.chain_hash);
    expect(second.rc?.prev).toBe(handoverPrev(old.chain_hash));
    expect(verifyRc([old, second], { expect_genesis: true })).toEqual({ ok: true, length: 2, sealed: 1 });
  }, 90_000);
});
