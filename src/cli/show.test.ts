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
import { materialAhashOf, type SuppressionOutcome } from "../policy/bind.js";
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
import { makeShowCommand, type ShowView, showJson, showText } from "./show.js";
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
  const run = (id: string, form: { json?: true } = {}) =>
    show({
      command: { name: "show", id, ...form },
      config,
      log: createObsLogger({ level: "silent" }),
      paths,
      env: {},
      stdout: (s) => void out.push(s),
    } satisfies CommandContext);
  /** One line, however the terminal wrapped it. */
  const flat = () => flatten(out.join(""));
  const json = async (id: string) => {
    out.length = 0;
    expect(await run(id, { json: true })).toEqual({ kind: "exit", code: 0 });
    return JSON.parse(out.join(""));
  };
  return { bucket, store, config, out, run, json, flat, text: () => out.join("") };
}

const flatten = (text: string): string => text.replace(/\s+/g, " ");

/** A signed exception and the finding it was signed for. */
function exceptionFixture() {
  const target = { ...cited(), severity: { ...cited().severity, assigned: "high" as const } };
  const bound = {
    ...suppression(),
    rule_id: "V-004",
    fingerprint: FINGERPRINT,
    ahash_at_suppression: materialAhashOf(target, { byEid: (eid) => (eid === EID ? evidence() : undefined) }),
  };
  const applied = { ...target, state: "SUPPRESSED" as const, suppression: { id: "S-0012", expires: bound.expires } };
  const view = (matching: Finding[], suppressed: Finding[] = [], outcome?: SuppressionOutcome): ShowView => ({
    kind: "suppression",
    suppression: bound,
    view: { run_id: RUN_B, suppressed, matching },
    outcomes: new Map(outcome === undefined ? [] : [[FINDING_ID, outcome]]),
    now: NOW,
  });
  return { target, bound, applied, view };
}

/** Every kind `show` reads, from one stored run. */
async function everyKind() {
  const h = await harness();
  await h.store.putFindings(boardFor(RUN_B, [cited()]));
  await h.store.putSnapshot(snapshotFor(RUN_B));
  const ids = [
    ["run", RUN_B],
    ["finding", FINDING_ID],
    ["evidence", EID],
    ["event", TID],
    ["group", GID],
    ["rule", "V-052"],
  ] as const;
  const shown: { kind: string; id: string; text: string; json: string }[] = [];
  for (const [kind, id] of ids) {
    h.out.length = 0;
    await h.run(id);
    const text = h.text();
    h.out.length = 0;
    await h.run(id, { json: true });
    shown.push({ kind, id, text, json: h.text() });
  }
  const { applied, view } = exceptionFixture();
  const exception = view([applied], [applied]);
  shown.push({ kind: "suppression", id: "S-0012", text: showText(exception), json: showJson(exception) });
  return shown;
}

describe("warden show", () => {
  it("prints every kind for a person: no JSON, no internal words, 80 columns, and where the record is", async () => {
    for (const { kind, id, text } of await everyKind()) {
      expect(text, kind).not.toMatch(/^\s*[{}]/m);
      expect(text, kind).not.toMatch(/step 10b|repost_next|evidence_index|ahash|SUPPRESSION_ORPHAN|V-025|\bbundle\b/);
      expect(text, kind).not.toMatch(/undefined|\[object/);
      expect(text.split("\n")[0], kind).toContain(id);
      for (const line of text.trimEnd().split("\n"))
        if (line.trim().includes(" ")) expect(line.length, line).toBeLessThanOrEqual(80);
      expect(text.endsWith(`\n\nFull record: warden show ${id} --json\n`), text).toBe(true);
    }
  });

  it("prints every kind as one object with sorted keys", async () => {
    for (const { kind, id, json } of await everyKind()) {
      const record = JSON.parse(json);
      expect(record, kind).toMatchObject({ v: 1, kind, id });
      expect(Object.keys(record), kind).toEqual(Object.keys(record).sort());
      expect(json, kind).toBe(`${JSON.stringify(record, null, 2)}\n`);
    }
  });

  it("prints the built-in rule's description and limits", async () => {
    const h = await harness();
    expect(await h.run("V-052")).toEqual({ kind: "exit", code: 0 });
    expect(h.flat()).toContain("V-052 · Numbered intent marker in a CloudTrail name");
    expect(h.flat()).toContain("naming clue that alone cannot identify the caller or trigger Defend");
    expect(h.text()).toContain("\nThe console lists its findings.\n");
    expect(await h.json("V-052")).toMatchObject({
      title: "Numbered intent marker in a CloudTrail name",
      what: expect.stringContaining("trigger Defend"),
    });
  });

  it("names a listed resource gap on an older OK receipt", () => {
    const marker = "d".repeat(32);
    const m = manifestFor(RUN_B);
    m.coverage.receipts = [
      { ...receipt(), errors: [{ api: "iam:ListAccessKeys", code: `ListedResourceVanished.${marker}`, count: 1 }] },
    ];
    const text = showText({
      kind: "run",
      view: { run_id: RUN_B, latest: true, manifest: m, board: null, post: null },
    });
    expect(text).toContain("\n  Reads      1 partial\n");
    expect(text).toContain("\nReads with gaps or errors\n  iam, 123456789012/global: PARTIAL\n");
    expect(flatten(text)).toContain(`1 resource vanished after listing before iam:ListAccessKeys (resource ${marker})`);
  });

  it("prints a run for a person, and the record only when asked", async () => {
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
    const stored = manifestFor(RUN_B, { baseline_run_id: RUN_A, baseline_status: "OK" });
    expect(await h.run(RUN_B)).toEqual({ kind: "exit", code: 0 });
    expect(h.text()).toBe(`Run ${RUN_B}: complete (latest)
  Time       8 Sep 2026, 06:00 UTC to 8 Sep 2026, 06:20 UTC
  Findings   1 open of 1 (1 critical, 0 high)
  Coverage   2 accounts, 3 Regions
  Clusters   1/1 watched from AWS · Warden runs inside 1/1
  Reads      1 complete
  Controls   0 failed, 11 passed, 0 not applicable
  Org mode   delegated
  Delivery   accepted 8 Sep 2026, 06:21 UTC
  Compared   with run ${RUN_A}

Hashes
  Report hash
    ${stored.report_hash}
  Chain hash
    ${stored.chain_hash}
  Image digest
    ${stored.image_digest}

Clusters
  reference-cluster (123456789012, us-west-2)
    read from AWS; read from inside 8 Sep 2026, 06:10 UTC

Full record: warden show ${RUN_B} --json
`);

    const record = await h.json(RUN_B);
    expect(record).toMatchObject({
      latest: true,
      manifest: { run_id: RUN_B, state: "COMPLETE", baseline_run_id: RUN_A, baseline_status: "OK", repost_next: false },
      delivery: { push_status: 200, posted_at: "2026-09-08T06:21:00Z", attempts: 1, payloads: 1 },
      findings: { open: 1, total: 1, critical: 1, high: 0, self_checks: 0, by_state: { NEW: 1 } },
    });
    expect(record.manifest).not.toHaveProperty("evidence_index");

    const older = await harness();
    expect(await older.run(RUN_A)).toEqual({ kind: "exit", code: 0 });
    expect(older.text()).toMatch(/^Run \S+: complete \(older\)\n/);
    expect(older.flat()).toContain("Delivery not confirmed; the next run sends new findings again");
    expect(older.flat()).toContain("Findings not recorded for this run");
    expect(older.flat()).toContain("Compared with no earlier run");
    expect(await older.json(RUN_A)).toMatchObject({ latest: false, delivery: null, findings: null });
  });

  it("says a run stopped before its summary, and keeps what it did record", () => {
    const view: ShowView = {
      kind: "run",
      view: { run_id: RUN_B, latest: false, manifest: null, board: boardFor(RUN_B, [cited()]), post: null },
    };
    expect(showText(view)).toMatch(new RegExp(`^Run ${RUN_B}: stopped before it wrote its summary\n`));
    expect(showText(view)).toContain("\n  Findings   1 open of 1 (1 critical, 0 high)\n");
    expect(showText(view)).toContain(`\nHashes\n  Report hash\n    ${view.view.board?.report_hash}\n`);
    expect(JSON.parse(showJson(view))).toMatchObject({ manifest: null, findings: { open: 1 } });
  });

  // The coverage runbook and the check copy send a reader here for a receipt's errors and how far its read got.
  it("prints each troubled receipt's errors, denials, failed controls and reach", () => {
    const m = manifestFor(RUN_B);
    const control = receipt().controls[0];
    if (control === undefined) throw new Error("Missing control");
    m.coverage.receipts = [
      receipt(),
      {
        ...receipt(),
        status: "PARTIAL",
        reason: "AccessDenied",
        next_token_exhausted: false,
        pages_skipped: 2,
        errors: [
          { api: "iam:ListAccessKeys", code: "AccessDenied", count: 3, cause: "ScpDeny" },
          { api: "iam:GetUser", code: "Throttling", count: 1 },
        ],
        controls: [{ ...control, control_id: "C3", status: "FAIL" }],
        expected_actions_denied: ["iam:ListAccessKeys"],
      },
      // A read that finished can still hold a denial worth reading.
      { ...receipt(), region: "us-east-1", errors: [{ api: "kms:GetKeyPolicy", code: "AccessDenied", count: 1 }] },
      {
        ...receipt(),
        collector: "orgs",
        status: "SKIPPED",
        reason: "NoOrganization",
        next_token_exhausted: false,
        pages: 0,
        items: 0,
        controls: [],
      },
    ];
    const text = showText({
      kind: "run",
      view: { run_id: RUN_B, latest: true, manifest: m, board: null, post: null },
    });
    expect(text).toContain("\n  Reads      2 complete, 1 partial, 1 skipped\n");
    expect(text).toContain(`
Reads with gaps or errors
  iam, 123456789012/global: PARTIAL AccessDenied
    iam:ListAccessKeys: AccessDenied, 3 times (service control policy)
    iam:GetUser: Throttling, 1 time
    Permissions denied: iam:ListAccessKeys
    Controls failed: C3
    Read: 3 pages, 120 items, 2 pages skipped, not everything was read
  iam, 123456789012/us-east-1: OK
    kms:GetKeyPolicy: AccessDenied, 1 time
    Read: 3 pages, 120 items
  orgs, 123456789012/global: SKIPPED NoOrganization

Full record:`);
  });

  it.each([
    [200, "accepted 8 Sep 2026, 06:21 UTC"],
    [202, "accepted 8 Sep 2026, 06:21 UTC"],
    // 204 is Warden's own mark for a run that pushed nothing: no one accepted anything.
    [204, "nothing sent by the run itself; the ledger lists alert deliveries"],
    [302, "not accepted (302)"],
    [503, "not accepted (503)"],
    ["PUSH_FAILED", "not accepted (PUSH_FAILED)"],
    ["pending", "pending"],
  ] as const)("says what became of a delivery answered %s", (push_status, words) => {
    const post = {
      run_id: RUN_B,
      instance_id: INSTANCE,
      posted_at: "2026-09-08T06:21:00Z",
      push_status,
      digest_sha256: "a".repeat(64),
      attempts: 1,
      payloads: 1,
    };
    const text = showText({
      kind: "run",
      view: { run_id: RUN_B, latest: true, manifest: manifestFor(RUN_B), board: null, post },
    });
    expect(text).toContain(`\n  Delivery   ${words}\n`);
  });

  it("keeps Warden's own rows, failed controls and an uncertain comparison in sight", () => {
    const manifest = manifestFor(RUN_B, { baseline_run_id: RUN_A, baseline_status: "SUSPECT" });
    manifest.coverage.controls = { pass: 11, fail: 1, na: 0 };
    const own: Finding = { ...cited(), finding_id: "f/2222222222", rule_id: "V-025" };
    const view: ShowView = {
      kind: "run",
      view: { run_id: RUN_B, latest: true, manifest, board: boardFor(RUN_B, [cited(), own]), post: null },
    };
    const text = flatten(showText(view));
    expect(text).toContain("Findings 1 open of 1 (1 critical, 0 high)");
    expect(text).toContain("Warden 1 finding about Warden itself, counted apart");
    expect(text).toContain("Controls 1 failed, 11 passed, 0 not applicable");
    expect(text).toContain(`Compared with run ${RUN_A}, a starting point Warden doubts`);
    expect(JSON.parse(showJson(view)).findings).toMatchObject({ total: 1, self_checks: 1 });
  });

  // Every cluster in the estate is counted and named here, whatever reads it. `clusters 1 resident (4
  // not resident)` described the install; two ratios over the discovered count describe the estate, and a row
  // per cluster says how each was read.
  it("counts every cluster in the estate and names each with how it was read", async () => {
    const h = await harness();
    const base = manifestFor(RUN_B, { baseline_run_id: RUN_A, baseline_status: "OK" });
    const row = (name: string, over: object = {}) => ({
      account: base.coverage.clusters[0]?.account ?? "",
      region: "us-west-2",
      name,
      resident: false,
      observation: "aws" as const,
      observed_from_aws: true,
      inside_reason: "NoInClusterReader" as const,
      ...over,
    });
    const others = [
      ...["cluster-b", "cluster-c", "cluster-d"].map((name) => row(name)),
      row("cluster-e", { observed_from_aws: false, inside_reason: "CollectorSilent" }),
    ];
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
    expect(text).toContain("  Clusters   4/5 watched from AWS · Warden runs inside 1/5\n");
    expect(text).not.toContain("not resident");
    for (const name of ["cluster-b", "cluster-c", "cluster-d"])
      expect(text).toContain(
        `  ${name} (123456789012, us-west-2)\n    read from AWS; not read from inside: no reader in the cluster\n`,
      );
    // A reason without its own words keeps its code.
    expect(text).toContain(
      "  cluster-e (123456789012, us-west-2)\n    AWS read not confirmed; not read from inside: CollectorSilent\n",
    );
  });

  it("prints a finding with its cited record, and exits 1 on an unknown id", async () => {
    const h = await harness();
    await h.store.putFindings(boardFor(RUN_B, [cited()]));
    await h.store.putEvidence(RUN_B, [evidence()]);
    expect(await h.run(FINDING_ID)).toEqual({ kind: "exit", code: 0 });
    const text = h.text();
    expect(
      text.slice(0, text.indexOf("\nEvidence\n")),
    ).toBe(`Finding ${FINDING_ID}: Access keys minted across users in a burst
  Severity   critical (rule range: high to critical)
  State      new, in the latest run
  Rule       V-004
  Where      account 123456789012, Region global
  Seen       first 8 Sep 2026, 06:00 UTC; last 8 Sep 2026, 06:00 UTC
  Group      ${GID}
  Resources
    user-7 (AWS::IAM::User, identity)
`);
    expect(h.flat()).toContain(`iam:GetAccountAuthorizationDetails (${EID}), account 123456789012, global, read`);
    expect(text).toContain("- PasswordEnabled = true");
    expect(text).not.toContain("stable_id_h");
    await expect(h.run("f/1111111111")).rejects.toMatchObject({ code: "NOT_FOUND", exitCode: 1 });

    const record = await h.json(FINDING_ID);
    expect(record).toMatchObject({
      run_id: RUN_B,
      latest: true,
      rule_id: "V-004",
      rule_version: "1.2",
      state: "NEW",
      severity: { assigned: "critical", floor: "high", ceiling: "critical" },
      group_id: GID,
      resources: [{ handle: "user-7", type: "AWS::IAM::User", asset_class: "identity" }],
      evidence: { records: [{ ref: EID, values: [{ field: "PasswordEnabled", value: "true" }] }] },
    });
    for (const raw of ["facts", "fingerprint", "untrusted", "fingerprints"]) expect(record).not.toHaveProperty(raw);
  });

  it("names the older run a finding was last recorded in, and its exception", async () => {
    const h = await harness();
    const f = {
      ...cited(),
      state: "SUPPRESSED" as const,
      suppression: { id: "S-0012", expires: "2026-11-01T00:00:00Z" },
    };
    await h.store.putFindings(boardFor(RUN_A, [f]));
    await h.run(FINDING_ID);
    expect(h.flat()).toContain(`State suppressed, in an older run (${RUN_A})`);
    expect(h.text()).toContain("\n  Exception  S-0012, until 1 Nov 2026, 00:00 UTC\n");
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
    const withheld = "Value withheld by the secret check.";
    await h.run(record.eid);
    expect(h.text()).toContain(`\n  Type = ${withheld}\n`);
    expect(h.text()).not.toContain(credential);
    expect(await h.json(record.eid)).toMatchObject({ record: { material: { Type: withheld } } });
    expect(h.text()).not.toContain(credential);
    h.out.length = 0;
    await h.run(TID);
    expect(h.text()).toContain(`\n  Error      ${withheld}\n`);
    expect(h.text()).toContain(TID);
    expect(h.text()).not.toContain(credential);
    expect(await h.json(TID)).toMatchObject({ record: { tid: TID, error_code: withheld } });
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
    expect(h.flat()).toContain(`${event.event_name} (${event.tid})`);
    expect(await h.json(FINDING_ID)).toMatchObject({ evidence: { records: [{ ref: event.tid }] } });
  });

  it("prints evidence, an event and a group", async () => {
    const h = await harness();
    await h.store.putFindings(boardFor(RUN_B, [cited()]));
    await h.store.putSnapshot(snapshotFor(RUN_B));
    await h.run(EID);
    expect(h.text()).toMatch(new RegExp(`^Evidence ${EID}: iam\\.user\n`));
    expect(h.text()).toContain("\n  Where      account 123456789012, Region global\n");
    expect(h.flat()).toContain("Read iam:GetAccountAuthorizationDetails,");
    expect(h.flat()).toContain("Kept in the snapshot of the latest run");
    expect(h.text()).toContain("\nRecorded fields\n");
    expect(h.text()).toContain("\n  PasswordEnabled = true\n");
    h.out.length = 0;
    await h.run(TID);
    expect(h.text()).toBe(`Event ${TID}: CreateAccessKey
  Service    iam.amazonaws.com
  Time       8 Sep 2026, 06:00 UTC
  Where      account 123456789012, Region us-east-1
  Caller     user-7 (IAMUser)
  Change     yes, this call can change things
  Network    org_egress
  Client     aws_cli

Full record: warden show ${TID} --json
`);
    h.out.length = 0;
    await h.run(GID);
    expect(h.text()).toBe(`Group ${GID}: 1 finding in the latest run
  ${FINDING_ID}: Access keys minted across users in a burst
    critical, new, V-004

Full record: warden show ${GID} --json
`);
    expect(await h.json(GID)).toMatchObject({
      run_id: RUN_B,
      findings: [{ finding_id: FINDING_ID, rule_id: "V-004", state: "NEW", severity: "critical" }],
    });
    await expect(h.run("g-99")).rejects.toMatchObject({
      code: "NOT_FOUND",
      message: "g-99: No findings in the latest run. The console keeps the history.",
    });
    await expect(h.run("t/00000000-0000-4000-8000-000000000000")).rejects.toMatchObject({ code: "NOT_FOUND" });
  });

  it("prints at most 40 recorded fields, one line each, and says how many are left", () => {
    const material = {
      ...Object.fromEntries(Array.from({ length: 40 }, (_, i) => [`Field${i}`, i])),
      Nested: { Rules: [{ Port: 22 }, { Port: 443 }], None: [] },
    };
    const view = (over: object): ShowView => ({
      kind: "evidence",
      view: { run_id: RUN_B, latest: true, source: "evidence", record: { ...evidence(), material: over } as never },
    });
    const text = showText(view(material));
    expect(text.match(/^ {2}\S+ = /gm)).toHaveLength(40);
    expect(text).toContain("\n  and 3 more in the full record\n");
    const nested = showText(view({ Nested: material.Nested }));
    for (const line of ["Nested.Rules[0].Port = 22", "Nested.Rules[1].Port = 443", "Nested.None = none"])
      expect(nested).toContain(`\n  ${line}\n`);
    // A stored value cannot move the cursor or start a line of its own.
    const hostile = showText(view({ Note: "a\nRun forged: complete\u001b[2J" }));
    expect(hostile).toContain("\n  Note = a Run forged: complete [2J\n");
  });

  // the git file is retired, so a suppression id names a signed ledger record this command does not fold. The subject
  // moved: show points at Settings, Exceptions; the engine outcome lines stay the suppression view's.
  it("names where a suppression lives now, and renders the engine's outcome on the board", async () => {
    const { target, bound, applied, view } = exceptionFixture();
    const h = await harness(suppressionsYaml([bound]));
    await expect(h.run("S-0012")).rejects.toMatchObject({
      code: "NOT_FOUND",
      message: expect.stringContaining("Settings, Exceptions"),
    });
    await expect(h.run("K-12")).rejects.toMatchObject({ code: "NOT_FOUND" });
    expect(showText(view([applied], [applied]))).toBe(`Exception S-0012: in force, 54 days left
  Expires    1 Nov 2026, 00:00 UTC
  Rule       V-004
  Covers     findings up to high
  Reason     documented exception
  Owner      platform
  Silences   ${FINDING_ID}

Full record: warden show S-0012 --json
`);
    expect(JSON.parse(showJson(view([applied], [applied])))).toMatchObject({
      rule_id: "V-004",
      reason: "documented_exception",
      owner: "platform",
      max_severity: "high",
      expires: "2026-11-01T00:00:00Z",
      days_left: 54,
      run_id: RUN_B,
      applied_to: [FINDING_ID],
    });
    expect(showJson(view([applied], [applied]))).not.toMatch(/fingerprint|note|ahash/);
    const none = "No current finding matches this exception, so it silences nothing.";
    expect(flatten(showText(view([])))).toContain(none);

    const lapsed = view([target], [], "ahash_mismatch");
    expect(flatten(showText(lapsed))).toContain(
      `Matched, but not silenced ${FINDING_ID}: Access keys minted across users in a burst high, new, V-004 The evidence changed after the exception was signed.`,
    );
    expect(JSON.parse(showJson(lapsed))).toMatchObject({
      applied_to: [],
      not_applied: [{ finding_id: FINDING_ID, outcome: "ahash_mismatch" }],
    });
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
    await h.run(FINDING_ID, { json: true });
    expect(h.text()).not.toContain("STR#1");
    expect(h.text()).not.toMatch(/AKIA[0-9A-Z]{16}/);
  });

  it.each([{}, { json: true as const }])(
    "surfaces a mid-show refusal swallowed by a secondary read without printing partial output %j",
    async (form) => {
      const h = await harness();
      const f = cited();
      await h.store.putFindings(boardFor(RUN_B, [f]));
      const expired = Object.assign(new Error("ExpiredToken"), {
        name: "ExpiredToken",
        $metadata: { httpStatusCode: 400 },
      });
      const manifestKey = `wardensec/wardensec/runs/${RUN_B}.manifest.json`;
      h.bucket.failGet = (key) => (key === manifestKey ? expired : null);
      await expect(h.run(FINDING_ID, form)).rejects.toBe(expired);
      expect(h.text()).toBe("");
    },
  );
});
