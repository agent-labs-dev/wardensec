import { describe, expect, it } from "vitest";
import { makeEstate } from "../config/__fixtures__/estate.js";
import { loadConfig } from "../config/load.js";
import { createObsLogger } from "../log.js";
import {
  EID,
  FINDING_ID,
  FINGERPRINT,
  finding,
  receipt,
  evidence as sampleEvidence,
  suppression,
  TID,
} from "../model/__fixtures__/samples.js";
import type { Finding } from "../model/finding.js";
import { stateKeys } from "../model/manifest.js";
import { ahashFor } from "../normalise/canonical.js";
import { materialAhashOf } from "../policy/bind.js";
import { gdFinding } from "../rules/__fixtures__/V-019.js";
import { citeEvent } from "../rules/build.js";
import {
  BUCKET,
  boardFor,
  fakeBucket,
  INSTANCE,
  manifestFor,
  RUN_A,
  RUN_B,
  silentLog,
  snapshotFor,
} from "../state/__fixtures__/fakes.js";
import { StateStore } from "../state/s3.js";
import { makeShowCommand, renderRun, renderSuppression } from "./show.js";
import type { CommandContext } from "./types.js";

const NOW = new Date("2026-09-08T06:00:00Z");
const GID = "g-01";

function evidence() {
  const record = sampleEvidence();
  return { ...record, ahash: ahashFor(record.material, record.fingerprints) };
}

function cited(): Finding {
  return {
    ...finding(),
    evidence: [{ ref: EID, fields: ["material.PasswordEnabled"], ahash_at_eval: evidence().ahash }],
    group_id: GID,
  };
}

function suppressionsYaml(entries: object[]): string {
  return `suppressions:\n${entries.map((e) => `  - ${JSON.stringify(e)}`).join("\n")}\n`;
}

async function harness(suppressions?: string) {
  const bucket = fakeBucket();
  const store = new StateStore({ s3: bucket.client, bucket: BUCKET, instance_id: INSTANCE, log: silentLog });
  await store.putManifest(manifestFor(RUN_A, { baseline_run_id: null, baseline_status: "NONE" }));
  await store.putManifest(manifestFor(RUN_B, { baseline_run_id: RUN_A, baseline_status: "OK" }));
  const paths = makeEstate(suppressions === undefined ? {} : { suppressions });
  const config = loadConfig({ paths, env: {}, needs: { policy: true } });
  const out: string[] = [];
  const show = makeShowCommand({ store: () => store, now: () => NOW });
  const run = (id: string) =>
    show({
      command: { name: "show", id },
      config,
      log: createObsLogger({ level: "silent" }),
      paths,
      env: {},
      stdout: (s) => void out.push(s),
    } satisfies CommandContext);
  return { bucket, store, config, out, run, text: () => out.join("") };
}

describe("warden show", () => {
  it("prints the built-in rule's description and limits", async () => {
    const h = await harness();
    expect(await h.run("V-052")).toEqual({ kind: "exit", code: 0 });
    expect(h.text()).toContain("Numbered intent marker in a CloudTrail name");
    expect(h.text()).toContain("naming clue that alone cannot identify the caller or trigger Defend");
  });

  it("names a listed resource gap on an older OK receipt", () => {
    const marker = "d".repeat(32);
    const m = manifestFor(RUN_B);
    m.coverage.receipts = [
      { ...receipt(), errors: [{ api: "iam:ListAccessKeys", code: `ListedResourceVanished.${marker}`, count: 1 }] },
    ];
    const view = renderRun({ run_id: RUN_B, latest: true, manifest: m, board: null, post: null });
    expect(view).toContain("receipts PARTIAL 1");
    expect(view).toContain(`1 resource vanished after listing before iam:ListAccessKeys (resource ${marker})`);
  });

  it("prints a run: manifest summary without the evidence index, post and board counts", async () => {
    const h = await harness();
    await h.store.putFindings(boardFor(RUN_B, [cited()]));
    await h.store.putPost({
      run_id: RUN_B,
      instance_id: INSTANCE,
      posted_at: "2026-09-08T06:21:00Z",
      push_status: 200,
      digest_sha256: "a".repeat(64),
      attempts: 1,
      payloads: 1,
    });
    expect(await h.run(RUN_B)).toEqual({ kind: "exit", code: 0 });
    const text = h.text();
    expect(text).toContain(`run ${RUN_B} · COMPLETE · started 2026-09-08T06:00:00Z`);
    expect(text).toContain("latest bundle");
    expect(text).toContain(`baseline ${RUN_A} (OK)`);
    expect(text).toContain(
      "coverage: accounts 2 · regions 3 · clusters 1/1 watched from AWS · Warden runs inside 1/1 · collectors iam · receipts OK 1",
    );
    expect(text).toContain(
      "cluster 123456789012/us-west-2/reference-cluster · resident · aws OK · inside 2026-09-08T06:10:00Z",
    );
    expect(text).toContain("post: 200 at 2026-09-08T06:21:00Z");
    expect(text).toContain(
      "board: 1 open of 1 estate findings (1 critical, 0 high) · 0 Warden self-check rows · NEW 1",
    );
    expect(text).toContain("manifest (evidence_index omitted):");
    expect(text).not.toContain('"evidence_index"');
    const older = await harness();
    expect(await older.run(RUN_A)).toEqual({ kind: "exit", code: 0 });
    expect(older.text()).toContain("older bundle");
    expect(older.text()).toContain("post: none — unconfirmed delivery");
    expect(older.text()).toContain("board: absent");
  });

  // Every cluster in the estate is counted and named here, whatever reads it. `clusters 1 resident (4
  // not resident)` described the install; two ratios over the discovered count describe the estate, and a row
  // per cluster says how each was read.
  it("counts every cluster in the estate and names each with how it was read", async () => {
    const h = await harness();
    const base = manifestFor(RUN_B, { baseline_run_id: RUN_A, baseline_status: "OK" });
    const others = ["cluster-b", "cluster-c", "cluster-d", "cluster-e"].map((name) => ({
      account: base.coverage.clusters[0]?.account ?? "",
      region: "us-west-2",
      name,
      resident: false,
      observation: "aws" as const,
      observed_from_aws: true,
      inside_reason: "NoInClusterReader" as const,
    }));
    // The harness already stored RUN_B's manifest, and the store writes a run object once: this one is set in the
    // bucket directly.
    h.bucket.putJson(
      stateKeys.manifest(INSTANCE, RUN_B),
      manifestFor(RUN_B, {
        baseline_run_id: RUN_A,
        baseline_status: "OK",
        coverage: { ...base.coverage, clusters: [...base.coverage.clusters, ...others] },
      }),
    );
    expect(await h.run(RUN_B)).toEqual({ kind: "exit", code: 0 });
    const text = h.text();
    expect(text).toContain("clusters 5/5 watched from AWS · Warden runs inside 1/5");
    expect(text).not.toContain("not resident");
    for (const name of ["cluster-b", "cluster-c", "cluster-d", "cluster-e"]) {
      expect(text).toContain(`cluster 123456789012/us-west-2/${name} · aws · aws OK · inside none (NoInClusterReader)`);
    }
  });

  it("prints a finding with its cited record, and exits 1 on an unknown id", async () => {
    const h = await harness();
    await h.store.putFindings(boardFor(RUN_B, [cited()]));
    await h.store.putEvidence(RUN_B, [evidence()]);
    expect(await h.run(FINDING_ID)).toEqual({ kind: "exit", code: 0 });
    const text = h.text();
    expect(text).toContain(`finding ${FINDING_ID} · V-004 v1.2 · Access keys minted across users in a burst`);
    expect(text).toContain(
      `run ${RUN_B} (latest bundle) · NEW · critical [high..critical] · account 123456789012 · region global`,
    );
    expect(text).toContain("resources: user-7 AWS::IAM::User identity");
    expect(text).toContain(`iam:GetAccountAuthorizationDetails (${EID}), account 123456789012, global, read`);
    expect(text).toContain(`group: ${GID}`);
    expect(text).toContain("- PasswordEnabled = true");
    expect(text).not.toContain("stable_id_h");
    await expect(h.run("f/1111111111")).rejects.toMatchObject({ code: "NOT_FOUND", exitCode: 1 });
  });

  it("withholds a credential in a cited GuardDuty record and in an event error code", async () => {
    const h = await harness();
    const credential = ["sk", "fixture_example_1234"].join("_");
    const record = gdFinding("readback", { type: `UnauthorizedAccess:IAMUser/${credential}`, severity: 8.7 });
    await h.store.putEvidence(RUN_B, [record]);
    const snapshot = snapshotFor(RUN_B);
    await h.store.putSnapshot({
      ...snapshot,
      events: snapshot.events.map((event) => ({ ...event, error_code: credential })),
    });
    await h.run(record.eid);
    expect(h.text()).toContain('"Type": "Value withheld by the secret check."');
    expect(h.text()).not.toContain(credential);
    h.out.length = 0;
    await h.run(TID);
    expect(h.text()).toContain("error Value withheld by the secret check.");
    expect(h.text()).toContain('"error_code": "Value withheld by the secret check."');
    expect(h.text()).not.toContain(credential);
  });

  it("reads a finding's trail record from its recording snapshot", async () => {
    const h = await harness();
    const snapshot = snapshotFor(RUN_B);
    const event = snapshot.events[0];
    if (!event) throw new Error("Missing event");
    await h.store.putFindings(boardFor(RUN_B, [{ ...finding(), evidence: [citeEvent(event, ["event_name"])] }]));
    await h.store.putSnapshot(snapshot);
    await h.run(FINDING_ID);
    expect(h.text()).toContain(`${event.event_name} (${event.tid})`);
  });

  it("prints evidence, an event and a group", async () => {
    const h = await harness();
    await h.store.putFindings(boardFor(RUN_B, [cited()]));
    await h.store.putSnapshot(snapshotFor(RUN_B));
    await h.run(EID);
    expect(h.text()).toContain(`evidence ${EID} · iam.user · run ${RUN_B} (latest bundle, snapshot)`);
    expect(h.text()).toContain("account 123456789012 · region global · iam:GetAccountAuthorizationDetails page 1");
    h.out.length = 0;
    await h.run(TID);
    expect(h.text()).toContain(`event ${TID} · CreateAccessKey · iam.amazonaws.com · run ${RUN_B} (latest bundle)`);
    expect(h.text()).toContain("principal user-7 IAMUser · read_only false · src org_egress · ua aws_cli");
    h.out.length = 0;
    await h.run(GID);
    expect(h.text()).toContain(`group ${GID} · run ${RUN_B} (latest bundle) · 1 findings`);
    expect(h.text()).toContain(`${FINDING_ID} · V-004 · NEW · critical · Access keys minted across users in a burst`);
    await expect(h.run("g-99")).rejects.toMatchObject({ code: "NOT_FOUND" });
    await expect(h.run("t/00000000-0000-4000-8000-000000000000")).rejects.toMatchObject({ code: "NOT_FOUND" });
  });

  // the git file is retired, so a suppression id names a signed ledger record this command does not fold. The subject
  // moved: show points at Settings, Exceptions; the engine outcome lines stay renderSuppression's.
  it("names where a suppression lives now, and renders the engine's outcome on the board", async () => {
    const target = { ...cited(), severity: { ...cited().severity, assigned: "high" as const } };
    const bound = {
      ...suppression(),
      rule_id: "V-004",
      fingerprint: FINGERPRINT,
      ahash_at_suppression: materialAhashOf(target, { byEid: (eid) => (eid === EID ? evidence() : undefined) }),
    };
    const h = await harness(suppressionsYaml([bound]));
    await expect(h.run("S-0012")).rejects.toMatchObject({
      code: "NOT_FOUND",
      message: expect.stringContaining("Settings, Exceptions"),
    });
    await expect(h.run("K-12")).rejects.toMatchObject({ code: "NOT_FOUND" });
    const applied = { ...target, state: "SUPPRESSED" as const, suppression: { id: "S-0012", expires: bound.expires } };
    const text = renderSuppression(
      bound,
      { run_id: RUN_B, suppressed: [applied], matching: [applied] },
      new Map(),
      NOW,
    );
    expect(text).toContain(
      "suppression S-0012 · V-004 · documented_exception · owner platform · max high · expires 2026-11-01T00:00:00Z (54 d left)",
    );
    expect(text).toContain(`run ${RUN_B}: applied to ${FINDING_ID}`);
    expect(text).not.toContain("suppressions:");
    const orphan = renderSuppression(bound, { run_id: RUN_B, suppressed: [], matching: [] }, new Map(), NOW);
    expect(orphan).toContain("orphan — no finding carries this fingerprint (SUPPRESSION_ORPHAN");
  });

  it("explains why a cited name is withheld without printing its stored handle", async () => {
    const h = await harness();
    const f = cited();
    const record = evidence();
    f.evidence.push({ ref: record.eid, fields: ["material.UserName"], ahash_at_eval: record.ahash });
    await h.store.putFindings(boardFor(RUN_B, [f]));
    await h.store.putEvidence(RUN_B, [record]);
    await h.run(FINDING_ID);
    expect(h.text()).toContain("- UserName = Name withheld from evidence.");
    expect(h.text()).not.toContain("STR#1");
    expect(h.text()).not.toMatch(/AKIA[0-9A-Z]{16}/);
  });

  it("surfaces a mid-show refusal swallowed by a secondary read without printing partial output", async () => {
    const h = await harness();
    const f = cited();
    await h.store.putFindings(boardFor(RUN_B, [f]));
    const expired = Object.assign(new Error("ExpiredToken"), {
      name: "ExpiredToken",
      $metadata: { httpStatusCode: 400 },
    });
    const manifestKey = `wardensec/wardensec/runs/${RUN_B}.manifest.json`;
    h.bucket.failGet = (key) => (key === manifestKey ? expired : null);
    await expect(h.run(FINDING_ID)).rejects.toBe(expired);
    expect(h.text()).toBe("");
  });
});
