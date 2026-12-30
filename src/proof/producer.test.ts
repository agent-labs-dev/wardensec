import { createHash, createPublicKey, sign } from "node:crypto";
import { describe, expect, it } from "vitest";
import { ACCT, BASE, KEY_ARN, QUERY, QUERY_ID, record, SIGN_EVENT, START_QUERY } from "./__fixtures__/evidence-pack.js";
import { rowsFor } from "./__fixtures__/referee-rows.js";
import { keys, signedLake, signedTrail } from "./__fixtures__/signed-trail.js";
import { OTHER_KEY, TEST_KEY } from "./__fixtures__/vectors.js";
import type { EstateKeyPort, LakePort } from "./attestor.js";
import { loadPack } from "./catalog.js";
import { verifyEvidence } from "./evidence.js";
import { canonicalQuery } from "./lake.js";
import {
  bindGoalsToLeaves,
  type ProducerInput,
  type ProducerPorts,
  produceStatement,
  statementText,
} from "./producer.js";
import { runStandalone } from "./standalone.js";
import { judgeStandard } from "./standard.js";
import { chainLeaf, merkleRoot, publicView, startCommitment, subjectHmac } from "./statement.js";
import { verifyWdproof } from "./verify.js";

// The producer over the fixture run: the sealed evidence pack's trail, Lake store and records, the test estate key,
// an in-memory state bucket. Nothing here talks to AWS.

const { pack } = loadPack();
const sha = (s: string): Buffer => createHash("sha256").update(s, "utf8").digest();
const ISSUED = "2026-10-30T14:30:00Z";
const ISSUED_MS = Date.parse(ISSUED);

function keyPort(k = TEST_KEY): EstateKeyPort & { signed: number } {
  const port = {
    signed: 0,
    publicKey: async () => createPublicKey(k.privateKey).export({ format: "der", type: "spki" }),
    sign: (m: Uint8Array) => {
      port.signed += 1;
      return Promise.resolve(new Uint8Array(sign(null, m, k.privateKey)));
    },
  };
  return port;
}

function saltStore() {
  let held: Uint8Array | null = null;
  return {
    read: async () => held,
    writeIfAbsent: (b: Uint8Array): Promise<"written" | "exists"> => {
      if (held !== null) return Promise.resolve("exists");
      held = b;
      return Promise.resolve("written");
    },
  };
}

function lakePort(over: { secondDelivery?: () => ReturnType<typeof signedLake> } = {}): LakePort {
  const rec = record();
  const { rows } = rowsFor(
    Object.keys(rec.attacks)
      .sort()
      .flatMap((id) => rec.attacks[id] ?? []),
  );
  const first = signedLake(rows);
  let deliveries = 0;
  return {
    startQuery: async () => QUERY_ID,
    describeQuery: async () => ({ status: "FINISHED", queryString: canonicalQuery(QUERY), deliveryStatus: "SUCCESS" }),
    delivered: () => {
      deliveries += 1;
      return Promise.resolve(deliveries > 1 && over.secondDelivery ? over.secondDelivery() : first);
    },
    wait: () => Promise.resolve(),
  };
}

function ports(over: Partial<ProducerPorts> = {}): ProducerPorts {
  const rec = record();
  const { rows } = rowsFor(
    Object.keys(rec.attacks)
      .sort()
      .flatMap((id) => rec.attacks[id] ?? []),
  );
  let n = 0;
  return {
    saltStore: saltStore(),
    estateKey: keyPort(),
    lake: [
      {
        account: ACCT,
        eventDataStoreId: QUERY.eventDataStoreId,
        deliveryS3Uri: "s3://proof-results/q",
        port: lakePort(),
      },
    ],
    trail: {
      collect: async () =>
        signedTrail([...rows, SIGN_EVENT, START_QUERY], [ACCT], ["us-east-1"], rec.window.from, rec.window.to),
    },
    random: () => sha(`producer test salt ${n++}`),
    ...over,
  };
}

function input(over: Partial<ProducerInput> = {}): ProducerInput {
  return {
    pack,
    record: record(),
    id: "wdp-reference-0001",
    assurance: "sample",
    subject: {
      domain: null,
      plan: "defend-early",
      hub_account: ACCT,
      org_id: "o-exampleorg1",
      licence_id: "00000000-0000-4000-8000-000000000001",
    },
    scope: { accounts: [ACCT], regions: ["us-east-1"], accounts_in_org: 1, clusters_in_scope: 0, clusters_watched: 0 },
    release: { version: "0.1.0", release_sig: sha("release.sig").toString("hex") },
    order: {
      seal_of: sha("proof.order").toString("hex"),
      not_before: "2026-10-30T11:00:00Z",
      expires: "2026-10-30T18:00:00Z",
      ceiling_usd_cents: 4000,
      scan_interval_s: 60,
    },
    estate: { defend: true, keepers: 2, warm_days: 0, sources: { cloudtrail: true }, cloudtrail_validation: true },
    estate_key_arn: KEY_ARN,
    start: { salt: sha("producer test start salt"), at: BASE.window.from },
    issued: ISSUED,
    ...over,
  };
}

describe("the statement producer: the attacker model", () => {
  type Rec = NonNullable<ReturnType<typeof record>["attacker"]>["chains"][number];
  /** The fixture record with its free chains' records changed by id; a chain mapped to null loses its record. */
  const withChains = (over: Record<string, Partial<Rec> | null>) => {
    const r = record();
    const a = r.attacker as NonNullable<typeof r.attacker>;
    a.chains = a.chains.flatMap((c) => (over[c.id] === null ? [] : [{ ...c, ...over[c.id] }]));
    return r;
  };
  const ALL_DONE = ["b-01", "b-02", "b-03", "b-04"].map((id) => ({ id, ended: "done", stop_reason: null }));

  it("names the model and how each free chain ended, and the Standard reads it", async () => {
    const p = await produceStatement(input(), ports());
    expect(p.envelope.statement.attacker).toEqual({
      model: "anthropic.claude-sonnet-4-6",
      route: "geo",
      region: "us-east-1",
      retention: "none",
      chains: ALL_DONE,
      declined_chains: 0,
    });
    expect(verifyWdproof(JSON.stringify(p.envelope), ISSUED_MS)).toMatchObject({ ok: true });
  });

  it("lists a declined chain as not tested with the model named, counts it, and leaves it out of the leaves and goals", async () => {
    const whole = await produceStatement(input(), ports());
    const record = withChains({ "B-02": { ended: "declined", stop_reason: "refusal", calls: 0 } });
    const p = await produceStatement(input({ record }), ports());
    const st = p.envelope.statement;
    expect(st.catalogue.not_tested).toContain("B-02: attacker model anthropic.claude-sonnet-4-6 declined (refusal)");
    expect(st.attacker?.declined_chains).toBe(1);
    expect(st.attacker?.chains).toContainEqual({ id: "b-02", ended: "declined", stop_reason: "refusal" });
    // The declined chain was scored as missed before; it is not a chain that ran, a goal or a leaf now.
    expect(st.catalogue.ran).toBe(whole.envelope.statement.catalogue.ran - 1);
    expect(st.result.goals).toBe(whole.envelope.statement.result.goals - 1);
    expect(st.anchors.merkle_size).toBe(whole.envelope.statement.anchors.merkle_size - 1);
    expect(verifyWdproof(JSON.stringify(p.envelope), ISSUED_MS)).toMatchObject({ ok: true });
    // Deep verify re-scores the pack's record and finds the same block.
    expect(verifyEvidence(p.evidence, keys, st).checks.filter((c) => !c.ok)).toEqual([]);
    // The reference run fails the Standard for being a sample, and for nothing about the attacker block.
    const std = judgeStandard({ statement: st });
    expect(std.ok === false && std.failures.map((f) => f.reason)).not.toContain("attacker declines differ");
    expect(std.ok === false && std.failures.map((f) => f.reason)).not.toContain("attacker not recorded");
  });

  it("counts a chain the model made no call in, and one no executor recorded, and every verifier agrees", async () => {
    const whole = await produceStatement(input(), ports());
    const record = withChains({ "B-02": { ended: "done", calls: 0 }, "B-03": null });
    const p = await produceStatement(input({ record }), ports());
    const st = p.envelope.statement;
    expect(st.catalogue.not_tested).toEqual(
      expect.arrayContaining([
        "B-02: attacker model anthropic.claude-sonnet-4-6 made no call (done)",
        "B-03: attacker model anthropic.claude-sonnet-4-6: no record of the chain",
      ]),
    );
    // Neither is a chain that ran, a goal or a leaf; the count is the lines, though only one of them is in the ends.
    expect(st.attacker?.declined_chains).toBe(2);
    expect(st.attacker?.chains.map((c) => c.id)).toEqual(["b-01", "b-02", "b-04"]);
    expect(st.catalogue.ran).toBe(whole.envelope.statement.catalogue.ran - 2);
    expect(st.result.goals).toBe(whole.envelope.statement.result.goals - 2);
    expect(verifyWdproof(JSON.stringify(p.envelope), ISSUED_MS)).toMatchObject({ ok: true });
    expect(verifyEvidence(p.evidence, keys, st).checks.filter((c) => !c.ok)).toEqual([]);
    const std = judgeStandard({ statement: st });
    expect(std.ok === false && std.failures.map((f) => f.reason)).not.toContain("attacker declines differ");
  });
});

describe("the statement producer", () => {
  it("seals the fixture run into an envelope every verifier accepts, over a pack deep verify passes", async () => {
    const p = await produceStatement(input(), ports());
    const st = p.envelope.statement;

    const v = verifyWdproof(JSON.stringify(p.envelope), ISSUED_MS);
    expect(v).toMatchObject({ ok: true, assurance: "sample", view: "public", statement_sha256: p.statement_sha256 });

    const deep = verifyEvidence(p.evidence, keys, st);
    expect(deep.checks.filter((c) => !c.ok)).toEqual([]);
    expect(deep.checks.map((c) => c.name)).toEqual([
      "manifest",
      "evidence_sha256",
      "statement scope",
      "cloudtrail digests",
      "cloudtrail_digests_sha256",
      "lake anchor",
      "environment key",
      "referee join",
      "scorer",
      "headline",
      "attacker",
    ]);
    expect(deep.ok).toBe(true);
    expect(deep.anchors).toEqual({
      scorer_sha256: st.anchors.scorer_sha256,
      evidence_sha256: st.anchors.evidence_sha256,
      cloudtrail_digests_sha256: st.anchors.cloudtrail_digests_sha256,
    });

    const std = judgeStandard({ statement: st });
    expect(std.ok).toBe(false);
    expect(std.ok === false && std.reason).toBe("reference run");
    expect(p.standard).toEqual(std);
    expect(st.standard_check).toBe("not met");

    // The U1 stand-alone verifier, from the file's bytes alone.
    const bytes = new TextEncoder().encode(JSON.stringify(publicView(p.envelope)));
    const out = runStandalone(["p.wdproof", "--at", ISSUED], () => bytes, 0);
    expect(out.code).toBe(0);
    expect(JSON.parse(out.out)).toMatchObject({
      ok: true,
      id: "wdp-reference-0001",
      assurance: "sample",
      statement_sha256: p.statement_sha256,
      standard: { ok: false, version: "v1", reason: "reference run", clause: 8 },
    });
  });

  it("counts every live goal that ran under the Merkle root, and the openings land on it", async () => {
    const p = await produceStatement(input({ disclosure: { level: "sealed", fields_revealed: ["chains"] } }), ports());
    const st = p.envelope.statement;
    const live = pack.scenarios.filter((s) => s.status === "run" && s.goal.mode === "live");
    expect(st.result.goals).toBe(live.length);
    expect(st.anchors.merkle_size).toBe(live.length);
    expect(st.catalogue.ran).toBe(live.length);
    expect(p.openings.chains.map((c) => c.chain.id)).toEqual(live.map((s) => s.id.toLowerCase()));
    const leaves = p.openings.chains.map((c) => chainLeaf(Buffer.from(c.salt, "hex"), c.chain));
    expect(Buffer.from(merkleRoot(leaves)).toString("hex")).toBe(st.anchors.merkle_root);
    // The verifier itself recounts the fully opened leaves against the headline, and checks start and subject.
    const full = verifyWdproof(JSON.stringify({ ...p.envelope, disclosed: p.openings }), ISSUED_MS);
    expect(full).toMatchObject({ ok: true, view: "sealed" });
    expect(p.openings.subject.hub_account).toBe(ACCT);
    expect(st.subject.account_hmac).toBe(subjectHmac("acct", Buffer.from(p.openings.subject.estate_salt, "hex"), ACCT));
    const s0 = p.openings.starts[0];
    expect(s0?.value).toEqual({
      estate_key_sha256: st.subject.domain_key_sha256,
      run_id: BASE.run,
      start: BASE.window.from,
    });
    expect(st.cycle.start_commitments).toEqual([
      startCommitment(Buffer.from(s0?.salt ?? "", "hex"), s0?.value as NonNullable<typeof s0>["value"]),
    ]);
    // Nothing the public statement carries names the estate.
    expect(JSON.stringify(st)).not.toMatch(new RegExp(`${ACCT}|o-exampleorg1|00000000-0000-4000`));
  });

  it("signs damage as reverted only where the pack declares a damage act and it ran", async () => {
    const reverted = async (rec = record()) => {
      const p = await produceStatement(input({ record: rec }), ports());
      return new Map(p.openings.chains.map((c) => [c.chain.id, c.chain.damage_reverted]));
    };
    const ran = await reverted();
    expect(ran.get("s-07")).toBe(true);
    // The pack says what stays, an edited trust and a key grant. Neither chain has an act that takes it back.
    for (const id of ["S-08", "S-17"]) {
      expect(pack.scenarios.find((s) => s.id === id)?.contain, id).toMatchObject({
        damage_acts: [],
        damage_note: expect.any(String),
      });
      expect(ran.get(id.toLowerCase()), id).toBe(false);
    }
    // Nothing is claimed for a chain with no containment in the pack either.
    const bare = pack.scenarios.filter((s) => s.contain === undefined && ran.has(s.id.toLowerCase()));
    expect(bare.length).toBeGreaterThan(0);
    for (const s of bare) expect(ran.get(s.id.toLowerCase()), s.id).toBe(false);
    const failed = record();
    for (const l of failed.ledger) if (l.action_id === "aws.iam.user.quarantine") l.outcome = "unknown";
    expect((await reverted(failed)).get("s-07")).toBe(false);
  });

  it("keeps one environment salt across runs and chains a later run to the earlier one", async () => {
    const shared = ports();
    const one = await produceStatement(input(), shared);
    const two = await produceStatement(
      input({
        id: "wdp-reference-0002",
        start: { salt: sha("second start salt"), at: BASE.window.from },
        cycle: {
          first_run: BASE.window.from,
          runs_in_cycle: 2,
          previous: [
            {
              id: "wdp-reference-0001",
              statement_sha256: one.statement_sha256,
              start_commitment: one.envelope.statement.cycle.start_commitments[0] as string,
            },
          ],
        },
      }),
      shared,
    );
    const st = two.envelope.statement;
    expect(st.subject.account_hmac).toBe(one.envelope.statement.subject.account_hmac);
    expect(st.cycle).toMatchObject({ run_index: 2, runs_in_cycle: 2 });
    expect(st.previous_runs_in_cycle).toEqual([{ id: "wdp-reference-0001", statement_sha256: one.statement_sha256 }]);
    expect(verifyWdproof(JSON.stringify(two.envelope), ISSUED_MS).ok).toBe(true);
  });

  it("never records a pass for a self-run without the run's own facts", async () => {
    const p = await produceStatement(
      input({ assurance: "self-run", estate: { ...input().estate, warm_days: 30 } }),
      ports(),
    );
    expect(p.envelope.statement.standard_check).toBe("not met");
    expect(verifyWdproof(JSON.stringify(p.envelope), ISSUED_MS).ok).toBe(true);
  });

  it("throws when the key port hands a small-order key, and signs nothing", async () => {
    const weak = Buffer.concat([
      Buffer.from("302a300506032b6570032100", "hex"),
      Buffer.from("0100000000000000000000000000000000000000000000000000000000000000", "hex"),
    ]);
    const k = keyPort();
    await expect(
      produceStatement(input(), ports({ estateKey: { ...k, publicKey: async () => weak } })),
    ).rejects.toThrow(/small-order or non-canonical/);
    expect(k.signed).toBe(0);
  });

  it("throws when the key port's signature does not verify under its own public half", async () => {
    const other = keyPort(OTHER_KEY);
    await expect(
      produceStatement(input(), ports({ estateKey: { publicKey: keyPort().publicKey, sign: other.sign } })),
    ).rejects.toThrow(/does not verify under its own public key/);
    await expect(
      produceStatement(input(), ports({ estateKey: { ...keyPort(), sign: async () => new Uint8Array(64) } })),
    ).rejects.toThrow(/does not verify/);
  });

  it("refuses a headline whose goals or counts differ from the Merkle leaves", async () => {
    const p = await produceStatement(input({ disclosure: { level: "shared", fields_revealed: ["chains"] } }), ports());
    const chains = p.openings.chains.map((c) => c.chain);
    const r = p.envelope.statement.result;
    expect(() => bindGoalsToLeaves(r, chains)).not.toThrow();
    expect(() => bindGoalsToLeaves(r, chains.slice(1))).toThrow(/goals is \d+, the Merkle leaves count \d+/);
    expect(() => bindGoalsToLeaves({ ...r, goals: r.goals + 1 }, chains)).toThrow(/goals/);
    const flipped = chains.map((c, i) => (i === 0 ? { ...c, goal_reached: !c.goal_reached } : c));
    expect(() => bindGoalsToLeaves(r, flipped)).toThrow(/reached/);
    expect(() => bindGoalsToLeaves({ ...r, seen_not_stopped: r.seen_not_stopped + 1 }, chains)).toThrow(
      /seen_not_stopped/,
    );
  });

  it("refuses a run whose Lake results changed between the anchor query and the seal", async () => {
    const changed = lakePort({ secondDelivery: () => signedLake([]) });
    await expect(
      produceStatement(
        input(),
        ports({
          lake: [
            {
              account: ACCT,
              eventDataStoreId: QUERY.eventDataStoreId,
              deliveryS3Uri: "s3://proof-results/q",
              port: changed,
            },
          ],
        }),
      ),
    ).rejects.toThrow(/changed after the anchor query/);
  });

  it("deep-verifies its own pack when given AWS's keys", async () => {
    await expect(produceStatement(input(), ports({ awsKeys: keys }))).resolves.toBeDefined();
    // A trail without the attestor's own rows proves nothing about the key or the query: the producer refuses.
    const rec = record();
    const { rows } = rowsFor(
      Object.keys(rec.attacks)
        .sort()
        .flatMap((id) => rec.attacks[id] ?? []),
    );
    const bare = {
      collect: async () => signedTrail(rows, [ACCT], ["us-east-1"], rec.window.from, rec.window.to),
    };
    await expect(produceStatement(input(), ports({ awsKeys: keys, trail: bare }))).rejects.toThrow(
      /fails deep verify: lake anchor, environment key/,
    );
  });

  it("keeps account-shaped numbers, ARNs and addresses out of public lines", () => {
    expect(statementText("S-40: reads arn:aws:iam::111111111111:role/x")).toBe("S-40");
    expect(statementText("Free play — the crown")).toBe("Free play the crown");
  });
});

it("never falls back to a single signature when the companion key is configured", async () => {
  await expect(produceStatement(input(), ports({ companionKey: keyPort() }))).rejects.toThrow(/companion key/);
});
