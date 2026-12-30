import { sign } from "node:crypto";
import { describe, expect, it } from "vitest";
import { canon } from "../authority/kernel/canon.js";
import { parseUtcSeconds } from "../authority/kernel/clock.js";
import {
  type ProofOrderView,
  type ProofPublishView,
  type ProofRecords,
  readProofOrder,
} from "../authority/kernel/kinds/proof.js";
import type { JsonObject } from "../authority/kernel/kinds/read.js";
import { createObsLogger } from "../log.js";
import { UsageError } from "../model/errors.js";
import { ACCOUNT, RUN as EVENTS_RUN, F2_HUMAN, F4_LEAKED_KEY } from "../proof/__fixtures__/anchor-events.js";
import { build as buildPack, BASE as PACK_RECORD } from "../proof/__fixtures__/evidence-pack.js";
import { measured, request } from "../proof/__fixtures__/run-request.js";
import { RUN } from "../proof/__fixtures__/scope.js";
import { keys as awsKeys } from "../proof/__fixtures__/signed-trail.js";
import {
  FIXTURE_AT_MS,
  fixtureEnvelope,
  fixtureStatement,
  type Mut,
  resign,
  TEST_KEY,
} from "../proof/__fixtures__/vectors.js";
import { statementAttacker } from "../proof/attacker.js";
import { headlineOfScore } from "../proof/evidence.js";
import type { ListerInput } from "../proof/lister.js";
import { ProofLogRefusal } from "../proof/live/runner-client.js";
import { buildPlan, type Launch, preflight } from "../proof/run-plan.js";
import { canonicalJson, publicView, seal } from "../proof/statement.js";
import type { AttackerRec } from "../proof/types.js";
import { verifyWdproof } from "../proof/verify.js";
import { type ProofDeps, parseProof, proofCommandWith } from "./proof.js";

// Every AWS-facing dependency is a stub: these tests read and write nothing outside memory.

const BODY_SHA = "d".repeat(64);
const CREATED = "2026-11-01T09:00:00Z";
const STORE = `arn:aws:cloudtrail:eu-west-1:${ACCOUNT}:eventdatastore/0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0`;
const VOLUME = `arn:aws:ec2:eu-west-1:${ACCOUNT}:volume/vol-0abc`;

const plan = buildPlan(request(), preflight(request(), measured()));

/** The signed body as the keeper signed it: the header's own fields plus the plan's order fields, canonical. */
function signedBody(over: Partial<Record<string, unknown>> = {}): string {
  return canon({
    ctx: "wardensec.authority.v2",
    kind: "proof.order",
    created: CREATED,
    ...JSON.parse(JSON.stringify(plan.order)),
    ...over,
  } as JsonObject);
}

/** The applied order exactly as the fold reads it out of the signed body. */
function view(body: string, over: Partial<ProofOrderView> = {}): ProofOrderView {
  const order = readProofOrder(JSON.parse(body) as JsonObject, parseUtcSeconds(CREATED) as number);
  if (order === null) throw new Error("the fixture body is not a proof.order");
  return {
    seq: 7,
    body_sha256: BODY_SHA,
    author: "k-alice",
    effective_at: 0,
    order,
    ended_at: null,
    sealed: null,
    ...over,
  };
}

interface Harness {
  deps: ProofDeps;
  out: string[];
  files: Map<string, string>;
  launched: Launch[];
  stopped: string[];
  torn: string[];
  scored: string[];
  /** The plan each score was given, by the plan's run id, or null when it was given none. */
  scoredWith: (string | null)[];
  published: { run: string; level: string; licence: string; wdproof: string }[];
  withdrawn: string[];
}

function harness(
  o: {
    records?: ProofRecords;
    inventory?: Omit<ListerInput, "run">;
    now?: number;
    packs?: Map<string, ReadonlyMap<string, Uint8Array>>;
    stopped?: { outcome: "stopped" | "not-a-breach" | "no-such-run" | "ended"; incomplete: string[] };
  } = {},
): Harness {
  const files = new Map<string, string>([
    ["plan.json", JSON.stringify(plan)],
    ["request.json", JSON.stringify(request())],
    ["ok.wdproof", JSON.stringify(fixtureEnvelope())],
    [
      "next.json",
      JSON.stringify({ run_id: "n3w4run5", not_before: "2027-01-02T09:00:00Z", expires: "2027-01-02T15:00:00Z" }),
    ],
  ]);
  const h: Harness = {
    out: [],
    files,
    launched: [],
    stopped: [],
    torn: [],
    scored: [],
    scoredWith: [],
    published: [],
    withdrawn: [],
    deps: undefined as unknown as ProofDeps,
  };
  const empty = { tagged: [], principals: [], rows: [], survivors: new Set<string>(), stores: [], k8s: [] };
  h.deps = {
    now: () => o.now ?? Date.parse("2026-11-02T10:00:00Z"),
    read: (p) => {
      const t = files.get(p);
      if (t === undefined) throw new Error(`no fixture file ${p}`);
      return Buffer.from(t);
    },
    writeNew: (p, t) => {
      if (files.has(p)) throw new Error("exists");
      files.set(p, t);
    },
    orders: () => Promise.resolve(o.records ?? { orders: [view(signedBody())], publishes: [] }),
    measure: () => Promise.resolve(measured()),
    launch: (l) => {
      h.launched.push(l);
      return Promise.resolve();
    },
    status: (v) => Promise.resolve({ run: v.order.run_id, state: "RUNNING", lines: ["spend within the ceiling"] }),
    stop: (r) => {
      h.stopped.push(r);
      return Promise.resolve(o.stopped ?? { outcome: "stopped", incomplete: [] });
    },
    score: (_v, out, p) => {
      h.scored.push(out);
      h.scoredWith.push(p === undefined ? null : p.request.run_id);
      return Promise.resolve(["goals reached: 0"]);
    },
    teardown: (v) => {
      h.torn.push(v.order.run_id);
      return Promise.resolve();
    },
    inventory: () => Promise.resolve(o.inventory ?? empty),
    readDir: (p) => {
      const pack = o.packs?.get(p);
      if (pack === undefined) throw new Error(`no fixture pack ${p}`);
      return pack;
    },
    publicKeys: () => Promise.resolve(awsKeys),
    publish: (r, i) => {
      h.published.push({
        run: r,
        level: i.level,
        licence: i.licence,
        wdproof: Buffer.from(i.wdproof).toString("utf8"),
      });
      return Promise.resolve('{"entry":42}');
    },
    withdraw: (r) => {
      h.withdrawn.push(r);
      return Promise.resolve('{"entry":43}');
    },
  };
  return h;
}

async function run(h: Harness, argv: string[]): Promise<number> {
  const command = parseProof(argv.slice(1));
  const r = await proofCommandWith(() => h.deps)({
    command,
    log: createObsLogger({ level: "silent" }),
    stdout: (t) => h.out.push(...t.trimEnd().split("\n")),
  });
  if (r.kind !== "exit") throw new Error("proof exits");
  return r.code;
}

describe("cli/proof: arguments", () => {
  it("takes each verb with its own arguments", () => {
    expect(parseProof(["up", "plan.json", "--dry-run"])).toEqual({
      name: "proof",
      verb: "up",
      file: "plan.json",
      dry_run: true,
    });
    expect(parseProof(["down", RUN, "--from", "x.export"])).toEqual({
      name: "proof",
      verb: "down",
      run: RUN,
      from: "x.export",
    });
    expect(parseProof(["verify", "a.wdproof", "--at", "2026-10-30T00:00:00Z"]).at_ms).toBe(FIXTURE_AT_MS);
  });

  it("refuses unknown verbs, flags, missing --out and bad run ids", () => {
    expect(() => parseProof(["launch"])).toThrow(UsageError);
    expect(() => parseProof(["up", "plan.json", "--force"])).toThrow(/unknown option/);
    expect(() => parseProof(["stop", RUN, "--dry-run"])).toThrow(/takes no --dry-run/);
    expect(() => parseProof(["plan", "request.json"])).toThrow(/--out/);
    expect(() => parseProof(["down", "Not-A-Run"])).toThrow(/not a run id/);
    expect(() => parseProof(["seal", RUN])).toThrow(/needs <run> <file>/);
  });
});

describe("cli/proof: acceptance (U10)", () => {
  it("up --dry-run prints stack params byte-equal to the signed order", async () => {
    const body = signedBody();
    const h = harness({ records: { orders: [view(body)], publishes: [] } });
    expect(await run(h, ["proof", "up", "plan.json", "--dry-run"])).toBe(0);
    expect(h.out).toHaveLength(1);
    const printed = h.out[0] as string;
    const launch = JSON.parse(printed) as Launch;
    // The printed order is the signed body's order fields, byte for byte.
    const signed = JSON.parse(body) as Record<string, unknown>;
    const fields = Object.fromEntries(Object.keys(plan.order).map((k) => [k, signed[k]]));
    expect(canonicalJson(launch.order)).toBe(canonicalJson(fields));
    expect(printed).toContain(canonicalJson(fields).slice(1, -1));
    expect(launch.order_body_sha256).toBe(BODY_SHA);
    // Each stack carries the signed run, the signed order's hash, and the template the signed change set names.
    expect(launch.stacks.map((s) => s.account)).toEqual(
      signed.scope && (signed.scope as { accounts: string[] }).accounts,
    );
    for (const s of launch.stacks) {
      expect(s.Tags).toEqual([{ Key: "wardensec-proof", Value: signed.run_id }]);
      expect(s.TemplateURL).toBe(plan.change_set.template_url);
      expect(s.Description).toBe(`Proof arena ${signed.run_id}, order ${BODY_SHA}`);
    }
    // The bytes are canonical: a second run prints the same line.
    const again = harness({ records: { orders: [view(body)], publishes: [] } });
    await run(again, ["proof", "up", "plan.json", "--dry-run"]);
    expect(again.out[0]).toBe(printed);
    expect(h.launched).toEqual([]);
  });

  it("up refuses a plan the signed order does not match, and launches nothing", async () => {
    const h = harness({ records: { orders: [view(signedBody({ ceiling_usd_cents: 40_000 }))], publishes: [] } });
    expect(await run(h, ["proof", "up", "plan.json", "--dry-run"])).toBe(1);
    expect(h.out).toEqual(["refused: the plan's ceiling_usd_cents is not the signed order's"]);
    expect(h.launched).toEqual([]);
  });

  it("down exits 1 on any tagged leftover", async () => {
    const h = harness({
      inventory: { tagged: [VOLUME], principals: [], rows: [], survivors: new Set(), stores: [], k8s: [] },
    });
    expect(await run(h, ["proof", "down", RUN])).toBe(1);
    expect(h.torn).toEqual([RUN]);
    expect(h.out).toContain(`left behind (tagged): ${VOLUME}`);
  });

  it("down exits 1 on a fake untagged create in the call log", async () => {
    // The fixture rows belong to the anchor fixtures' run; the order here is that run's.
    const records = { orders: [view(signedBody({ run_id: EVENTS_RUN }))], publishes: [] };
    for (const row of [F2_HUMAN, F4_LEAKED_KEY]) {
      const fake = { ...row, eventName: "CreateVolume", resources: [{ ARN: VOLUME, accountId: ACCOUNT }] };
      const h = harness({
        records,
        inventory: { tagged: [], principals: [], rows: [fake], survivors: new Set([VOLUME]), stores: [], k8s: [] },
      });
      expect(await run(h, ["proof", "down", EVENTS_RUN])).toBe(1);
      expect(h.out).toContain(`left behind (untagged, from its create row): ${VOLUME}`);
    }
  });

  it('a PENDING_DELETION event data store prints "deleting (AWS 7-day hold)" and exits 0', async () => {
    const h = harness({
      inventory: {
        tagged: [STORE],
        principals: [],
        rows: [],
        survivors: new Set(),
        stores: [{ arn: STORE, name: `wardensec-proof-${RUN}`, status: "PENDING_DELETION" }],
        k8s: [],
      },
    });
    expect(await run(h, ["proof", "down", RUN])).toBe(0);
    expect(h.out).toEqual([`${STORE}: deleting (AWS 7-day hold)`, "left behind: nothing"]);
  });
});

describe("cli/proof: the other verbs", () => {
  it("preflight exits 0 when the order can be signed, and plan writes the plan and prints the fields to sign", async () => {
    const h = harness();
    expect(await run(h, ["proof", "preflight", "request.json"])).toBe(0);
    expect(h.out.at(-1)).toBe("ready: the order can be signed");
    expect(await run(h, ["proof", "plan", "request.json", "--out", "new-plan.json"])).toBe(0);
    expect(JSON.parse(h.files.get("new-plan.json") as string).order).toEqual(plan.order);
    expect(h.out).toContain(`proof.order fields to sign: ${canonicalJson(plan.order)}`);
  });

  it("preflight exits 1 and names the install service when one does not hold", async () => {
    const h = harness();
    h.deps = {
      ...h.deps,
      measure: async () =>
        measured({ gates: [{ id: "trail-validation", held: false, fix: "turn on log-file validation" }] }),
    };
    expect(await run(h, ["proof", "preflight", "request.json"])).toBe(1);
    expect(h.out).toContain("not ready: trail-validation: turn on log-file validation");
  });

  it("up hands the runner the launch only inside the signed window, and never for an ended or missing order", async () => {
    const inside = harness();
    expect(await run(inside, ["proof", "up", "plan.json"])).toBe(0);
    expect(inside.launched).toHaveLength(1);
    const early = harness({ now: Date.parse("2026-11-02T08:59:59Z") });
    expect(await run(early, ["proof", "up", "plan.json"])).toBe(1);
    expect(early.launched).toEqual([]);
    const ended = harness({ records: { orders: [view(signedBody(), { ended_at: 1 })], publishes: [] } });
    expect(await run(ended, ["proof", "up", "plan.json"])).toBe(1);
    const none = harness({ records: { orders: [], publishes: [] } });
    expect(await run(none, ["proof", "up", "plan.json", "--dry-run"])).toBe(1);
    expect(none.out).toEqual([`refused: no signed proof.order for run ${RUN}`]);
  });

  it("stop needs no order and no signature", async () => {
    const h = harness({ records: { orders: [], publishes: [] } });
    expect(await run(h, ["proof", "stop", RUN])).toBe(0);
    expect(h.stopped).toEqual([RUN]);
    expect(h.out).toEqual([`run ${RUN}: stopped. Warden is now removing what the run created.`]);
  });

  it("never says stopped when the session cutoff did not finish, or when Proof-Stop stopped nothing", async () => {
    const part = harness({ stopped: { outcome: "stopped", incomplete: ["account 210987654321: AccessDenied"] } });
    expect(await run(part, ["proof", "stop", RUN])).toBe(1);
    expect(part.out[0]).toMatch(/some of the run's AWS sessions may still be active/);
    expect(part.out).toContain("  not fenced: account 210987654321: AccessDenied");
    expect(part.out.join("\n")).not.toContain("stopped. Warden is now removing");
    const none = harness({ stopped: { outcome: "no-such-run", incomplete: [] } });
    expect(await run(none, ["proof", "stop", RUN])).toBe(1);
    expect(none.out).toEqual([
      `refused: run ${RUN}: not stopped (the stop service answered no-such-run). Check the run id, then run the stop command again`,
    ]);
    const ended = harness({ stopped: { outcome: "ended", incomplete: [] } });
    expect(await run(ended, ["proof", "stop", RUN])).toBe(0);
    expect(ended.out).toEqual([`run ${RUN}: already ended, so there was nothing to stop`]);
  });

  it("status and score read the run's order and print the runner's lines", async () => {
    const h = harness();
    expect(await run(h, ["proof", "status", RUN])).toBe(0);
    expect(await run(h, ["proof", "score", RUN, "--out", `${RUN}.wdproof`])).toBe(0);
    expect(h.out).toEqual([`run ${RUN}: RUNNING`, "spend within the ceiling", "goals reached: 0"]);
    expect(h.scored).toEqual([`${RUN}.wdproof`]);
  });

  it("score hands the plan file it was given to the seal, reads it as a plan, and works without one", async () => {
    const h = harness();
    expect(await run(h, ["proof", "score", RUN, "--out", "a.wdproof"])).toBe(0);
    expect(await run(h, ["proof", "score", RUN, "--plan", "plan.json", "--out", "b.wdproof"])).toBe(0);
    expect(h.scoredWith).toEqual([null, plan.request.run_id]);
    h.files.set("notplan.json", JSON.stringify({ schema: "other" }));
    expect(await run(h, ["proof", "score", RUN, "--plan", "notplan.json", "--out", "c.wdproof"])).toBe(1);
    expect(h.out.at(-1)).toBe("refused: the plan: not a Proof plan");
    expect(h.scored).toEqual(["a.wdproof", "b.wdproof"]);
    expect(() => parseProof(["stop", RUN, "--plan", "plan.json"])).toThrow(/takes no --plan/);
  });

  it("verify and export check the statement; a tampered statement fails", async () => {
    const h = harness({ now: FIXTURE_AT_MS });
    expect(await run(h, ["proof", "verify", "ok.wdproof"])).toBe(0);
    expect(h.out[0]).toMatch(/^verifies: statement [0-9a-f]{64}/);
    expect(await run(h, ["proof", "export", "ok.wdproof", "--out", "public.wdproof"])).toBe(0);
    expect(Object.keys(JSON.parse(h.files.get("public.wdproof") as string)).sort()).toEqual([
      "estate_key",
      "estate_sig",
      "format",
      "statement",
    ]);
    const env = fixtureEnvelope();
    h.files.set("bad.wdproof", JSON.stringify({ ...env, statement: { ...env.statement, id: "x" } }));
    expect(await run(h, ["proof", "verify", "bad.wdproof"])).toBe(1);
  });

  // P4: the CLI runs the Proof Standard as the stand-alone and browser verifiers do.
  it("verify says whether the file meets the Standard, and never calls a reference run a Warden Proof", async () => {
    const h = harness({ now: FIXTURE_AT_MS });
    h.files.set("sample.wdproof", JSON.stringify(fixtureEnvelope({ assurance: "sample", warmDays: 0 })));
    h.files.set("cold.wdproof", JSON.stringify(fixtureEnvelope({ warmDays: 2 })));
    expect(await run(h, ["proof", "verify", "ok.wdproof"])).toBe(0);
    expect(h.out[1]).toBe("meets Proof Standard v1");
    h.out.length = 0;
    expect(await run(h, ["proof", "verify", "sample.wdproof"])).toBe(0);
    expect(h.out[1]).toBe("reference run: not a Warden Proof");
    h.out.length = 0;
    expect(await run(h, ["proof", "verify", "cold.wdproof"])).toBe(0);
    expect(h.out[1]).toBe("not a Warden Proof: estate not warm (clause 8)");
  });

  it("seal prints the proof.seal fields over a verified statement of this run, once", async () => {
    // A statement whose order is the signed one: its body hash, window, ceiling and scan interval.
    const o = plan.order;
    const st = fixtureStatement();
    const mine = {
      ...st,
      order: {
        seal_of: BODY_SHA,
        not_before: o.not_before,
        expires: o.expires,
        ceiling_usd_cents: o.ceiling_usd_cents,
        scan_interval_s: o.scan_interval_s,
      },
      validity: { issued: "2026-11-02T16:00:00Z", expires: "2027-01-31T16:00:00Z" },
    };
    const env = seal(mine, TEST_KEY.raw, (m) => sign(null, m, TEST_KEY.privateKey));
    const at = Date.parse("2026-11-03T00:00:00Z");
    const h = harness({ now: at });
    h.files.set("mine.wdproof", JSON.stringify(env));
    expect(await run(h, ["proof", "seal", RUN, "mine.wdproof"])).toBe(0);
    expect(h.out[0]).toMatch(
      /^proof\.seal fields to sign: \{"ref":\{"body_sha256":"d{64}","seq":7\},"statement_sha256":"[0-9a-f]{64}"\}$/,
    );
    // Another run's statement is refused, and so is a second seal.
    const other = harness({ now: FIXTURE_AT_MS });
    expect(await run(other, ["proof", "seal", RUN, "ok.wdproof"])).toBe(1);
    expect(other.out).toEqual([`refused: the statement's order is not run ${RUN}'s signed order`]);
    const sealed = harness({
      now: at,
      records: { orders: [view(signedBody(), { sealed: "e".repeat(64) })], publishes: [] },
    });
    sealed.files.set("mine.wdproof", JSON.stringify(env));
    expect(await run(sealed, ["proof", "seal", RUN, "mine.wdproof"])).toBe(1);
  });

  it("reprove keeps the footholds, renew may add some, and both write a new request", async () => {
    const h = harness();
    expect(await run(h, ["proof", "reprove", "plan.json", "next.json", "--out", "r2.json"])).toBe(0);
    expect(JSON.parse(h.files.get("r2.json") as string).footholds).toEqual(plan.request.footholds);
    h.files.set(
      "next2.json",
      JSON.stringify({
        ...JSON.parse(h.files.get("next.json") as string),
        add: [{ ...plan.request.footholds[1], n: 9 }],
      }),
    );
    expect(await run(h, ["proof", "reprove", "plan.json", "next2.json", "--out", "r3.json"])).toBe(1);
    expect(await run(h, ["proof", "renew", "plan.json", "next2.json", "--out", "r4.json"])).toBe(0);
    expect(JSON.parse(h.files.get("r4.json") as string).footholds).toHaveLength(5);
  });
});

// DEEP-VERIFY-UNWIRED: `proof verify <file> --evidence <dir>` runs the auditor's check over the sealed pack.
/** A statement sealed over the fixture's signed order, its hash, and its public view as `proof export` writes it. */
function mine(): { env: unknown; sha: string; publicText: string; at: number } {
  const o = plan.order;
  const st = fixtureStatement();
  const s = {
    ...st,
    order: {
      seal_of: BODY_SHA,
      not_before: o.not_before,
      expires: o.expires,
      ceiling_usd_cents: o.ceiling_usd_cents,
      scan_interval_s: o.scan_interval_s,
    },
    validity: { issued: "2026-11-02T16:00:00Z", expires: "2027-01-31T16:00:00Z" },
  };
  const env = seal(s, TEST_KEY.raw, (m) => sign(null, m, TEST_KEY.privateKey));
  const at = Date.parse("2026-11-03T00:00:00Z");
  const v = verifyWdproof(Buffer.from(JSON.stringify(env)), at);
  if (!v.ok) throw new Error(`the fixture statement does not verify: ${v.reason}`);
  return { env, sha: v.statement_sha256, publicText: `${canonicalJson(publicView(env as never))}\n`, at };
}

function published(
  sha: string,
  over: Partial<ProofPublishView> = {},
): { records: ProofRecords; publish: ProofPublishView } {
  const publish: ProofPublishView = {
    seq: 9,
    body_sha256: "f".repeat(64),
    effective_at: 0,
    order: BODY_SHA,
    statement_sha256: sha,
    level: "public",
    withdrawn_at: null,
    withdraw_reason: null,
    ...over,
  };
  return { records: { orders: [view(signedBody(), { sealed: sha })], publishes: [publish] }, publish };
}

describe("cli/proof: publish and withdraw", () => {
  const LIC = "licence.json";

  it("parses publish with --level and --licence, and withdraw with --reason", () => {
    expect(parseProof(["publish", RUN, "p.wdproof", "--level", "shared", "--licence", LIC])).toEqual({
      name: "proof",
      verb: "publish",
      run: RUN,
      file: "p.wdproof",
      level: "shared",
      licence: LIC,
    });
    expect(parseProof(["withdraw", RUN, "--reason", "estate_changed"])).toEqual({
      name: "proof",
      verb: "withdraw",
      run: RUN,
      reason: "estate_changed",
    });
    expect(() => parseProof(["publish", RUN, "p.wdproof", "--licence", LIC])).toThrow(
      /--level public or --level shared/,
    );
    expect(() => parseProof(["publish", RUN, "p.wdproof", "--level", "secret", "--licence", LIC])).toThrow(
      /--level public or --level shared/,
    );
    expect(() => parseProof(["publish", RUN, "p.wdproof", "--level", "public"])).toThrow(/--licence <file>/);
    expect(() => parseProof(["withdraw", RUN])).toThrow(/--reason/);
    expect(() => parseProof(["withdraw", RUN, "--reason", "bored"])).toThrow(/--reason with one of/);
    expect(() => parseProof(["score", RUN])).toThrow(/--out <file>/);
    expect(() => parseProof(["stop", RUN, "--level", "public"])).toThrow(/takes no --level/);
  });

  it("publishes the public view only after an applied proof.publish of that statement at that level", async () => {
    const m = mine();
    const h = harness({ now: m.at, records: published(m.sha).records });
    h.files.set("public.wdproof", m.publicText);
    h.files.set(LIC, '{"licence":"x"}');
    expect(await run(h, ["proof", "publish", RUN, "public.wdproof", "--level", "public", "--licence", LIC])).toBe(0);
    expect(h.published).toEqual([{ run: RUN, level: "public", licence: '{"licence":"x"}', wdproof: m.publicText }]);
    expect(h.out).toEqual([`run ${RUN}: published at level public; the Proof log's receipt: {"entry":42}`]);
  });

  it("refuses with no applied proof.publish, at another level, once withdrawn, or for another run's statement", async () => {
    const m = mine();
    const argv = (level: string) => ["proof", "publish", RUN, "public.wdproof", "--level", level, "--licence", LIC];
    const cases: [ProofRecords, string, RegExp][] = [
      [
        { orders: [view(signedBody(), { sealed: m.sha })], publishes: [] },
        "public",
        /No approver has approved publishing the result of run \w+ as public\. Next: /,
      ],
      [
        published(m.sha).records,
        "shared",
        /approved for public publication, not shared\. Next: repeat this command with --level public/,
      ],
      [
        published(m.sha, { withdrawn_at: 5, withdraw_reason: "superseded" }).records,
        "public",
        /was withdrawn \(superseded\)/,
      ],
      [
        { orders: [view(signedBody())], publishes: [] },
        "public",
        /Run \w+ has no signed result yet.* Next: an approver signs proof\.seal/,
      ],
      [published("a".repeat(64)).records, "public", /not the statement the ledger sealed for run/],
    ];
    for (const [records, level, why] of cases) {
      const h = harness({ now: m.at, records });
      h.files.set("public.wdproof", m.publicText);
      h.files.set(LIC, "{}");
      expect(await run(h, argv(level))).toBe(1);
      expect(h.out.join("\n")).toMatch(why);
      expect(h.published).toEqual([]);
    }
    // Another run's statement (its order is not this run's signed order) is refused before the ledger is asked.
    const other = harness({ now: FIXTURE_AT_MS, records: published(m.sha).records });
    other.files.set(LIC, "{}");
    expect(await run(other, ["proof", "publish", RUN, "ok.wdproof", "--level", "public", "--licence", LIC])).toBe(1);
    expect(other.out).toEqual([`refused: the statement's order is not run ${RUN}'s signed order`]);
    expect(other.published).toEqual([]);
    // No order at all.
    const none = harness({ now: m.at, records: { orders: [], publishes: [] } });
    none.files.set("public.wdproof", m.publicText);
    expect(await run(none, argv("public"))).toBe(1);
    expect(none.out).toEqual([`refused: no signed proof.order for run ${RUN}`]);
  });

  it("withdraws only after an applied proof.withdraw with that reason", async () => {
    const m = mine();
    const done = published(m.sha, { withdrawn_at: 5, withdraw_reason: "estate_changed" }).records;
    const h = harness({ now: m.at, records: done });
    expect(await run(h, ["proof", "withdraw", RUN, "--reason", "estate_changed"])).toBe(0);
    expect(h.withdrawn).toEqual([RUN]);
    expect(h.out).toEqual([`run ${RUN}: withdrawn (estate_changed); the Proof log's receipt: {"entry":43}`]);

    const wrong = harness({ now: m.at, records: done });
    expect(await run(wrong, ["proof", "withdraw", RUN, "--reason", "keeper_choice"])).toBe(1);
    expect(wrong.out).toEqual([
      `refused: The withdrawal approved for run ${RUN} gives the reason estate_changed, not keeper_choice. Next: repeat this command with --reason estate_changed`,
    ]);
    const live = harness({ now: m.at, records: published(m.sha).records });
    expect(await run(live, ["proof", "withdraw", RUN, "--reason", "keeper_choice"])).toBe(1);
    expect(live.out).toEqual([
      `refused: No approver has approved withdrawing run ${RUN}. Next: an approver signs proof.withdraw for it on the console's Proof page, then repeat this command`,
    ]);
    const none = harness({ now: m.at, records: { orders: [], publishes: [] } });
    expect(await run(none, ["proof", "withdraw", RUN, "--reason", "keeper_choice"])).toBe(1);
    expect([...wrong.withdrawn, ...live.withdrawn, ...none.withdrawn]).toEqual([]);
  });

  it("prints the module's refusal and exits 1 when the runner client refuses", async () => {
    const m = mine();
    const h = harness({
      now: m.at,
      records: published(m.sha, { withdrawn_at: 5, withdraw_reason: "superseded" }).records,
    });
    h.deps = {
      ...h.deps,
      withdraw: () => Promise.reject(new ProofLogRefusal("withdrawal", 409, '{"error":"unknown"}')),
    };
    expect(await run(h, ["proof", "withdraw", RUN, "--reason", "superseded"])).toBe(1);
    expect(h.out).toEqual(['refused: the Proof log refused the withdrawal (409): {"error":"unknown"}']);
  });
});

describe("cli/proof: verify --evidence", () => {
  const pack = buildPack();
  const h0 = headlineOfScore(pack.result.score);
  const ISSUED = "2026-10-30T14:30:00Z";
  /** A statement for the fixture pack: its anchors, scope, window and the headline its AWS-signed events score. */
  const envFor = (change: (s: Mut) => void = () => undefined): string => {
    const e = structuredClone(fixtureEnvelope()) as unknown as Mut;
    const s = e.statement;
    Object.assign(s.anchors, pack.anchors, { merkle_size: h0.goals });
    s.catalogue.ran = h0.goals;
    Object.assign(s.result, h0, { reachable_by_class: pack.result.score.summary.reachable_by_class });
    s.attacker = statementAttacker(pack.result.record.attacker as AttackerRec, s.catalogue.not_tested);
    Object.assign(s.scope, { accounts_in_scope: 1, accounts_in_org: 1, regions: ["us-east-1"] });
    s.scope.clusters_in_scope = s.scope.clusters_watched;
    s.scope.partial_scope = false;
    s.order.not_before = PACK_RECORD.window.from;
    s.order.expires = PACK_RECORD.window.to;
    s.validity = { issued: ISSUED, expires: "2027-01-20T14:30:00Z" };
    change(s);
    return JSON.stringify(resign(e));
  };
  const at = ["--at", "2026-10-30T15:00:00Z"];

  it("parses --evidence on verify only", () => {
    expect(parseProof(["verify", "s.wdproof", "--evidence", "pack/"]).evidence).toBe("pack/");
    expect(() => parseProof(["export", "s.wdproof", "--evidence", "pack/", "--out", "x"])).toThrow(UsageError);
  });

  it("prints every deep check and exits 0 when the pack backs the statement", async () => {
    const h = harness({ packs: new Map([["pack/", pack.files]]) });
    h.files.set("s.wdproof", envFor());
    expect(await run(h, ["proof", "verify", "s.wdproof", "--evidence", "pack/", ...at])).toBe(0);
    expect(h.out[0]).toMatch(/^verifies: statement/);
    const deep = h.out.filter((l) => l.startsWith("deep ") && !l.startsWith("deep verify:"));
    expect(deep.map((l) => l.split(":")[0])).toEqual([
      "deep manifest",
      "deep evidence_sha256",
      "deep statement scope",
      "deep cloudtrail digests",
      "deep cloudtrail_digests_sha256",
      "deep lake anchor",
      "deep environment key",
      "deep referee join",
      "deep scorer",
      "deep headline",
      "deep attacker",
    ]);
    for (const l of deep) expect(l).toMatch(/: ok/);
    expect(h.out.at(-1)).toBe("deep verify: the evidence supports this result");
  });

  it("exits 1 and names the check when the statement's headline is not what the signed events score", async () => {
    const h = harness({ packs: new Map([["pack/", pack.files]]) });
    h.files.set(
      "s.wdproof",
      envFor((s) => (s.result.seen_not_stopped = s.result.seen_not_stopped + 1)),
    );
    expect(await run(h, ["proof", "verify", "s.wdproof", "--evidence", "pack/", ...at])).toBe(1);
    expect(h.out.find((l) => l.startsWith("deep headline"))).toMatch(/FAILED: seen_not_stopped/);
    expect(h.out.at(-1)).toBe("deep verify: the evidence does not support this result. Do not rely on it");
  });
});

// P1: nothing in the live wiring is owed any more: every verb reaches the hub's Proof module (launch, status, stop,
// teardown, score, publish, withdraw) or the estate reads (measure, inventory, the seal's input). Building the wiring
// reaches nothing: the first call opens what it needs.
describe("the live wiring", () => {
  it("owes no member, and building it reaches nothing", async () => {
    const { liveProofDeps, owedProofDeps } = await import("./proof.js");
    expect(owedProofDeps()).toEqual([]);
    const deps = liveProofDeps({} as never) as unknown as Record<string, unknown>;
    for (const k of [
      "measure",
      "launch",
      "status",
      "stop",
      "score",
      "teardown",
      "inventory",
      "publish",
      "withdraw",
      "close",
    ])
      expect(typeof deps[k]).toBe("function");
  });
});
