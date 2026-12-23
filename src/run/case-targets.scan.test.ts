import { beforeAll, expect, it } from "vitest";
import { accessKeyReference, readCaseForDefend } from "../defend/case-input.js";
import { BECAUSE_MAX, statementIdOf } from "../intel/planreq.js";
import { investigateCase } from "../intel/playbook.js";
import type { EventRecord, EvidenceRecord, Finding, KeyedHash } from "../model/index.js";
import { ContainTarget } from "../model/run-contain.js";
import { ahashFor, vhashFor } from "../normalise/canonical.js";
import { globRegistriesFor } from "../normalise/globs.js";
import { eventAhash } from "../rules/build.js";
import { readTarget } from "../verifier/parse.js";
import { CLUSTER_ARN, HOME_REGION, HUB, PLANT } from "./__fixtures__/estate.js";
import { ENTRY_ARN, POD_UID, targetScan } from "./__fixtures__/scan-targets.js";
import { jewelsOfRun } from "./blast-step.js";
import {
  adminCandidates,
  arnIndexOf,
  hostResponsesOf,
  logEntryRefusals,
  runArnIndex,
  runCaseTargets,
  runContainOf,
} from "./case-targets.js";
import { compositionOf } from "./composition.js";
import { caseForDefendOf } from "./defend-preview.js";
import { podTarget } from "./scan-targets.js";
import { decideCases } from "./steps/cases.js";
import { investigationOf, runSeeds } from "./steps/common.js";

let result: Awaited<ReturnType<typeof targetScan>>["result"];
const observed: Awaited<ReturnType<typeof runCaseTargets>>[] = [];
beforeAll(async () => {
  ({ result } = await targetScan({
    caseTargets: async (ctx, a) => {
      const found = await runCaseTargets(ctx, a);
      observed.push(
        found,
        await runCaseTargets({ ...ctx, run: { ...ctx.run, config: { ...ctx.run.config, hosting: "ecs" } } }, a),
      );
      const plan = a.plan;
      if (plan) {
        try {
          a.plan = { ...plan, resident: null };
          observed.push(await runCaseTargets(ctx, a));
        } finally {
          a.plan = plan;
        }
      }
      return found;
    },
  }));
}, 120_000);

function caseWithPod() {
  const c = compositionOf(result.artifacts);
  const store = investigationOf(c)?.store;
  const [found, ecs, unscoped] = observed;
  if (!found || !ecs || !unscoped || !store) throw new Error("missing scan targets");
  const sample = runSeeds(store, result.artifacts.groups).cases[0];
  const pair = [...hostResponsesOf(result.artifacts.findings, store)].find(([, x]) => x.host.volatile.uid === POD_UID);
  if (!sample || !pair) throw new Error("expected a case and a live pod finding");
  const [id, response] = pair;
  // The posture finding does not seed an incident by itself. Exercise a case that includes it.
  const seed = {
    ...sample,
    seed_findings: [...sample.seed_findings, response.finding.finding_id],
    seed_refs: [...sample.seed_refs, response.host.eid],
  };
  const [record] = decideCases({
    store,
    seeds: [seed],
    investigations: [investigateCase(seed, store, { rows: 0, checks: 0 }).investigation],
    prior: [],
    decisions: [],
    sources: [],
    tick_ms: 900000,
    ...found,
  }).cases;
  if (!record) throw new Error("missing case");
  return { record, found, ecs, unscoped, id, store };
}

it("pins a live workload finding to the pod name and UID instead of its controller", () => {
  const { record, found, ecs, unscoped, id, store } = caseWithPod();
  const target = readTarget({
    cloud: "k8s",
    kind: "Pod",
    cluster_arn: CLUSTER_ARN,
    namespace: "payments",
    name: "worker-ab12",
    uid: POD_UID,
  });
  expect(Object.values(found.exact)).toContainEqual({ kind: "k8s.pod", target, role: null, node: null });
  expect(Object.values(ecs.exact).some((x) => x.kind === "k8s.pod")).toBe(false);
  expect(Object.values(unscoped.exact).some((x) => x.kind === "k8s.pod")).toBe(false);
  const input = caseForDefendOf(record, found.exact, store);
  const parsed = readCaseForDefend(input);
  expect(parsed).toMatchObject({ ok: true });
  if (parsed.ok)
    expect(parsed.value.actors.find((a) => a.actor_id === id)?.exact).toEqual({
      kind: "k8s.pod",
      target,
      role: null,
      node: null,
    });
}, 120_000);

it("merges the pod finding with the actor's draft statements once and preserves a full draft", () => {
  const { record, found, id, store } = caseWithPod();
  const pod = found.exact[id];
  if (pod?.kind !== "k8s.pod") throw new Error("missing exact pod");
  const actor = (input: ReturnType<typeof caseForDefendOf>) => input.actors.find((a) => a.actor_id === id);
  const citation = actor(caseForDefendOf(record, found.exact, store))?.because.statement_ids[0];
  if (!citation) throw new Error("missing pod citation");
  const draft = statementIdOf({ t: "seen_active", actor_id: id });
  const full = Array.from({ length: BECAUSE_MAX }, (_, i) => statementIdOf({ t: "seen_active", i }));
  for (const statements of [[draft], [draft, citation], full]) {
    const input = caseForDefendOf(
      {
        ...record,
        plan_request: {
          case_id: record.case.case_id,
          case_sha256: record.case_sha256,
          built_at: record.case.updated_at,
          urgency: "suspected",
          requests: [{ action: "k8s.pod.isolate", target: pod.target, time_box_s: 3600, actor_id: id }],
          because: { 0: statements },
          context: [],
          not_suggested: [],
        },
      },
      found.exact,
      store,
    );
    expect(actor(input)?.because.statement_ids).toEqual((statements === full ? [...full] : [draft, citation]).sort());
    expect(input.request?.items[0]?.statement_ids).toEqual(statements);
    expect(readCaseForDefend(input).ok).toBe(true);
  }
});

function source() {
  const { artifacts: a, run_id } = result;
  const c = compositionOf(a);
  const index = (f: Finding, evidence: EvidenceRecord[], events: EventRecord[] = []) => {
    const arns = arnIndexOf({
      evidence,
      events,
      arnOf: (h) => globRegistriesFor(c).arns.arnOf(h),
      handles: c.handles,
      keyed: c.keyed,
      entryCalls: c.entryCalls,
      principalIds: c.principalIds,
      residentArn: c.residentArn,
    });
    return (
      runContainOf(run_id, "b".repeat(64), [f], arns, { get: (id) => events.find((e) => e.tid === id) }).findings[0]
        ?.targets ?? []
    );
  };
  return { a, c, index };
}

const wrong = "b".repeat(32);
function altered(r: EvidenceRecord, material: EvidenceRecord["material"]) {
  return { ...r, material, ahash: ahashFor(material, r.fingerprints) };
}
function cite(f: Finding, r: EvidenceRecord) {
  return { ...f, evidence: [{ ref: r.eid, ahash_at_eval: r.ahash, fields: [] }] };
}

it("holds a bucket to the cited record, location, name and keyed ARN", () => {
  const { a, c, index } = source();
  const f = a.findings.find((x) => x.title === "Bucket readable by anyone");
  const r = a.evidence.find((x) => x.eid === f?.facts.bucket_ref);
  if (!f || !r) throw new Error("missing S3 exposure");
  const [t] = index(f, [r]);
  expect(t).toMatchObject({ type: "s3.bucket" });
  expect(ContainTarget.safeParse({ ...t, bucket: "unrelated-bucket" }).success).toBe(false);
  const handle = c.handles.resource("unrelated-bucket");
  for (const record of [
    { ...r, resource: { ...r.resource, handle } },
    { ...r, resource: { ...r.resource, stable_id_h: wrong } },
    { ...r, untrusted: { ...r.untrusted, "material.Name": c.handles.string("unrelated-bucket") } },
    { ...r, collector_run_id: "01J9ZK3Q8V5W2X7Y4N6M0P1R2S" },
    altered(r, { ...r.material, Arn_h: wrong }),
    altered(r, { ...r.material, Location: "eu-west-1" }),
  ])
    expect(index(cite(f, record), [record])).toEqual([]);
  expect(index({ ...f, resources: [] }, [r])).toEqual([]);
  expect(index({ ...f, account: "111122223333" }, [r])).toEqual([]);
  expect(index(cite(f, { ...r, ahash: "a".repeat(64) }), [r])).toEqual([]);
  expect(index({ ...f, title: "Bucket public read exposure not observed" }, [r])).toEqual([]);
});

it("joins the changed grantee only to its own verified access entry", () => {
  const { a, c, index } = source();
  const r = a.evidence.find(
    (x) => x.kind === "eks.access_entry" && x.material.principalArn_h === c.keyed(PLANT.ACCESS_ENTRY_PRINCIPAL),
  );
  if (!r) throw new Error("missing access entry");
  for (const name of ["CreateAccessEntry", "UpdateAccessEntry"]) {
    const f = a.findings.find((x) => x.rule_id === "V-012" && x.facts.event_name === name);
    const e = a.events.find((x) => x.tid === f?.evidence[0]?.ref);
    if (!e || !f) throw new Error(`missing ${name}`);
    const [t] = index(f, [r], [e]);
    expect(t).toMatchObject({ type: "eks.access_entry", arn: ENTRY_ARN, principal_arn: PLANT.ACCESS_ENTRY_PRINCIPAL });
    expect(ContainTarget.safeParse({ ...t, region: "eu-west-1" }).success).toBe(false);
    expect(ContainTarget.safeParse({ ...t, principal_arn: `arn:aws:iam::${HUB}:role/other` }).success).toBe(false);
    expect(index(f, [], [e])).toEqual([]);
    for (const record of [
      altered(r, { ...r.material, principalArn_h: wrong }),
      {
        ...r,
        resource: { ...r.resource, handle: c.handles.resource(ENTRY_ARN.replace("incident-admin", "app-role")) },
      },
      { ...r, resource: { ...r.resource, stable_id_h: wrong } },
      { ...r, cluster_attribution: { basis: "eks_api" as const, cluster: "another" } },
      { ...r, collector_run_id: "01J9ZK3Q8V5W2X7Y4N6M0P1R2S" },
    ])
      expect(index(f, [record], [e])).toEqual([]);
    for (const key of ["principalArn", "clusterName"]) {
      const swapped = { ...e, request: { ...e.request, [key]: c.handles.resource("other") } };
      expect(index(f, [r], [swapped])).toEqual([]);
    }
    const resource = { type: "AWS::EKS::AccessEntry", arn_h: c.keyed(ENTRY_ARN), handle: r.resource.handle };
    const fromEvent = (event: EventRecord) =>
      index({ ...f, evidence: [{ ref: event.tid, fields: [], ahash_at_eval: eventAhash(event) }] }, [], [event]);
    expect(fromEvent({ ...e, resources: [resource] })[0]).toEqual(t);
    expect(fromEvent({ ...e, resources: [{ ...resource, arn_h: wrong }] })).toEqual([]);
  }
});

it("pins a V-008 bucket only while its live public access block is not fully enabled", () => {
  const { a, c } = source();
  const bf = a.findings.find((x) => x.title === "Bucket readable by anyone");
  const br = a.evidence.find((x) => x.eid === bf?.facts.bucket_ref);
  const anyEvent = a.events[0];
  if (!bf || !br || !anyEvent) throw new Error("missing S3 exposure");
  const name = c.handles.expand(br.resource.handle)?.text;
  if (!name) throw new Error("bucket name does not expand");
  const event = {
    ...anyEvent,
    event_source: "s3.amazonaws.com",
    event_name: "DeleteBucketPublicAccessBlock",
    error_code: undefined,
    account: bf.account,
    request: { bucketName: c.handles.resource(name), bucketName_h: c.keyed(name) },
    resources: [],
  } as unknown as EventRecord;
  const finding = {
    ...bf,
    rule_id: "V-008",
    title: "Exposure setting written then reverted on one resource within 24 hours",
    facts: {},
    evidence: [{ ref: event.tid, fields: [], ahash_at_eval: eventAhash(event) }],
  } as unknown as Finding;
  const pins = (evidence: EvidenceRecord[]) => ({
    evidence,
    events: [event],
    arnOf: (h: KeyedHash) => globRegistriesFor(c).arns.arnOf(h),
    handles: c.handles,
    keyed: c.keyed,
    entryCalls: c.entryCalls,
    principalIds: c.principalIds,
    residentArn: c.residentArn,
  });
  const targetsOf = (evidence: EvidenceRecord[]) =>
    runContainOf(result.run_id, "b".repeat(64), [finding], arnIndexOf(pins(evidence)), {
      get: (id) => (id === event.tid ? event : undefined),
    }).findings[0]?.targets ?? [];
  const pab = (flags: Record<string, boolean>) =>
    altered(br, {
      ...br.material,
      Reads: { ...(br.material.Reads as Record<string, unknown>), public_access_block: true },
      PublicAccessBlockConfiguration: flags,
    } as EvidenceRecord["material"]);
  const exposed = pab({
    BlockPublicAcls: true,
    IgnorePublicAcls: true,
    BlockPublicPolicy: false,
    RestrictPublicBuckets: true,
  });
  expect(targetsOf([exposed]).some((t) => t.cloud === "aws" && t.type === "s3.bucket")).toBe(true);
  const blocked = pab({
    BlockPublicAcls: true,
    IgnorePublicAcls: true,
    BlockPublicPolicy: true,
    RestrictPublicBuckets: true,
  });
  expect(targetsOf([blocked]).some((t) => t.cloud === "aws" && t.type === "s3.bucket")).toBe(false);
  expect(targetsOf([blocked])).toEqual([]);
  // An answered read whose config is missing is unread, never exposed: confirmed absence is four explicit falses.
  const missing = altered(br, {
    ...br.material,
    Reads: { ...(br.material.Reads as Record<string, unknown>), public_access_block: true },
    PublicAccessBlockConfiguration: undefined,
  } as unknown as EvidenceRecord["material"]);
  expect(targetsOf([missing])).toEqual([]);
  // A baseline's bucket offer is not carried once this run's read shows the bucket fully blocked again.
  const entriesOf = (
    evidence: EvidenceRecord[],
    carried?: NonNullable<Parameters<typeof runContainOf>[6]>["carried"],
  ) =>
    runContainOf(
      result.run_id,
      "b".repeat(64),
      [finding],
      arnIndexOf(pins(evidence)),
      {
        get: (id) => (id === event.tid ? event : undefined),
      },
      undefined,
      carried === undefined ? {} : { carried },
    ).findings;
  const baseline = entriesOf([exposed])[0];
  if (baseline === undefined) throw new Error("missing baseline bucket offer");
  const carried = { made: new Set<string>(), contain: new Map([[finding.finding_id, baseline]]) };
  expect(entriesOf([blocked], carried)).toEqual([]);
  expect(entriesOf([exposed], carried)[0]?.targets.some((t) => t.cloud === "aws" && t.type === "s3.bucket")).toBe(true);
});

it("names why a V-012 entry join dropped its target, by closed code and nothing else", () => {
  const { a, c } = source();
  const r = a.evidence.find(
    (x) => x.kind === "eks.access_entry" && x.material.principalArn_h === c.keyed(PLANT.ACCESS_ENTRY_PRINCIPAL),
  );
  const f = a.findings.find((x) => x.rule_id === "V-012" && x.facts.event_name === "CreateAccessEntry");
  const e = a.events.find((x) => x.tid === f?.evidence[0]?.ref);
  if (!r || !f || !e) throw new Error("missing access entry finding");
  const probe = (finding: Finding, evidence: EvidenceRecord[], events: EventRecord[]) => {
    const reasons: string[] = [];
    const arns = arnIndexOf({
      evidence,
      events,
      arnOf: (h) => globRegistriesFor(c).arns.arnOf(h),
      handles: c.handles,
      keyed: c.keyed,
      entryCalls: c.entryCalls,
      principalIds: c.principalIds,
      residentArn: c.residentArn,
      entryRefusal: (reason) => reasons.push(reason),
    });
    const targets =
      runContainOf(result.run_id, "b".repeat(64), [finding], arns, {
        get: (id) => events.find((x) => x.tid === id),
      }).findings[0]?.targets ?? [];
    return { targets, reasons, refusals: arns.scan.entryRefusals, arns };
  };
  const cited = (event: EventRecord): Finding =>
    ({ ...f, evidence: [{ ref: event.tid, fields: [], ahash_at_eval: eventAhash(event) }] }) as Finding;
  const good = probe(cited(e), [r], [e]);
  expect(good.targets.some((t) => t.cloud === "aws" && t.type === "eks.access_entry")).toBe(true);
  expect(good.reasons).toEqual([]);
  const failed = probe(cited({ ...e, error_code: "AccessDenied" }), [r], [{ ...e, error_code: "AccessDenied" }]);
  expect(failed.targets).toEqual([]);
  expect(failed.reasons).toEqual(["event_failed"]);
  expect(failed.refusals).toEqual({ event_failed: 1 });
  // Production logging: one line per non-zero reason, the closed code and its count and nothing else.
  const lines: { event: string; fields: unknown }[] = [];
  logEntryRefusals(failed.arns, { warn: (event: string, fields: unknown) => lines.push({ event, fields }) } as never);
  expect(lines).toEqual([{ event: "cases.entry_refused", fields: { reason: "event_failed", count: 1 } }]);
  const quiet: unknown[] = [];
  logEntryRefusals(good.arns, { warn: (...args: unknown[]) => quiet.push(args) } as never);
  expect(quiet).toEqual([]);
  const elsewhere = probe({ ...cited(e), region: "eu-west-1" } as Finding, [r], [e]);
  expect(elsewhere.targets).toEqual([]);
  expect(elsewhere.reasons).toContain("region_mismatch");
  const swapped = { ...e, request: { ...e.request, principalArn: c.handles.resource("other") } };
  const other = probe(cited(swapped), [r], [swapped]);
  expect(other.targets).toEqual([]);
  expect(other.reasons.length).toBeGreaterThan(0);
  // Closed codes only: no ARN, account, name or hash can ride a diagnostic into a log.
  for (const reason of [...failed.reasons, ...elsewhere.reasons, ...other.reasons]) {
    expect(reason).toMatch(/^[a-z_]+$/);
    expect(reason).not.toContain("arn:");
    expect(reason).not.toContain(ENTRY_ARN);
    expect(reason).not.toContain(PLANT.ACCESS_ENTRY_PRINCIPAL);
  }
});

it("refuses a different pod, UID, namespace, group or cluster", () => {
  const { a, c } = source();
  const r = a.evidence.find((x) => x.kind === "k8s.pod" && x.volatile.uid === POD_UID);
  if (!r) throw new Error("missing pod");
  const check = (row: EvidenceRecord) => podTarget(c, { ...row, vhash: vhashFor(row.volatile) }, CLUSTER_ARN);
  expect(check(r)?.uid).toBe(POD_UID);
  for (const field of ["material.namespace", "material.controller_name", "volatile.pod_name"]) {
    expect(check({ ...r, untrusted: { ...r.untrusted, [field]: c.handles.string("different") } })).toBeUndefined();
  }
  const changes: EvidenceRecord["volatile"][] = [
    { uid: POD_UID.replace(/1$/, "2") },
    { pod_identity_h: wrong },
    { pod_count: 2 },
    { is_self: true },
  ];
  for (const change of changes) {
    expect(check({ ...r, volatile: { ...r.volatile, ...change } })).toBeUndefined();
  }
  expect(check({ ...r, resource: { ...r.resource, stable_id_h: wrong } })).toBeUndefined();
  expect(podTarget(c, r, CLUSTER_ARN.replace(HOME_REGION, "eu-west-1"))).toBeUndefined();
});

it("requires the instance profile's role generation to match the issued credentials", () => {
  const { a, index } = source();
  const f = a.findings.find((x) => x.facts.code === "INSTANCE_CREDS_OFF_HOST");
  const e = a.events.find((x) => x.tid === f?.evidence[0]?.ref);
  if (!e || !f) throw new Error("missing role session");
  const targets = (event: EventRecord) =>
    index({ ...f, evidence: [{ ref: event.tid, fields: [], ahash_at_eval: eventAhash(event) }] }, a.evidence, [event]);
  expect(targets(e).map((t) => (t.cloud === "aws" ? t.type : t.kind))).toEqual([
    "ec2.instance",
    "iam.role",
    "eks.access_entry",
  ]);
  expect(
    targets({ ...e, request: { ...e.request, "roleUse.issuerId_h": wrong } }).some(
      (t) => t.cloud === "aws" && t.type === "ec2.instance",
    ),
  ).toBe(false);
  expect(
    targets({ ...e, principal: { ...e.principal, session_name_h: wrong } }).some(
      (t) => t.cloud === "aws" && t.type === "ec2.instance",
    ),
  ).toBe(false);
});

it("selects the minted key and its user separately and verifies both inventory pins", () => {
  const { a, c, index } = source();
  const key = a.evidence.find(
    (r) => r.kind === "iam.access_key" && r.resource.stable_id_h === c.keyed(PLANT.ACCESS_KEY_ID),
  );
  const owner = a.evidence.find((r) => r.kind === "iam.user" && r.resource.stable_id_h === key?.material.UserId_h);
  const f = a.findings.find((f) => f.rule_id === "V-004" && f.facts.key_h === key?.resource.stable_id_h);
  if (!key || !owner || !f) throw new Error("missing key finding");
  const result = index(f, [key, owner]);
  const user = c.handles.expand(owner.resource.handle)?.text;
  const unique_id = c.principalIds?.get(owner.resource.stable_id_h);
  if (!unique_id || !user) throw new Error("missing verified owner");
  const pin = {
    type: "iam.access_key",
    key_ref: accessKeyReference({ cloud: "aws", account: f.account, unique_id }, PLANT.ACCESS_KEY_ID),
    arn: user,
    unique_id,
  };
  expect(JSON.stringify(result)).not.toContain(PLANT.ACCESS_KEY_ID);
  expect(result).toContainEqual(expect.objectContaining(pin));
  expect(result).toContainEqual(expect.objectContaining({ type: "iam.user", arn: user }));
  expect(index(f, [key, owner, owner])).not.toContainEqual(expect.objectContaining(pin));
  expect(index(f, [key, { ...owner, material: { ...owner.material, Arn_h: c.keyed("foreign") } }])).not.toContainEqual(
    expect.objectContaining(pin),
  );
});

it("resolves long inventory and event ARNs without trusting a display prefix or an unrelated registry entry", () => {
  const { a, c } = source();
  const key = a.evidence.find(
    (r) => r.kind === "iam.access_key" && r.resource.stable_id_h === c.keyed(PLANT.ACCESS_KEY_ID),
  );
  const owner = a.evidence.find((r) => r.kind === "iam.user" && r.resource.stable_id_h === key?.material.UserId_h);
  const event = a.events[0];
  if (!owner || !key || !event) throw new Error("missing fixture");
  const user = `arn:aws:iam::${HUB}:user/${"engineering/".repeat(9)}reviewer`;
  const role = `arn:aws:iam::${HUB}:role/aws-reserved/sso.amazonaws.com/eu-west-1/AWSReservedSSO_SecurityAdministrationTeam_0123456789abcdef`;
  const userHash = c.keyed(user);
  const roleHash = c.keyed(role);
  const names = new Map([
    [userHash, user],
    [roleHash, role],
  ]);
  const arnOf = (h: KeyedHash) => names.get(h);
  const handle = c.handles.resource(user);
  const long = altered({ ...owner, resource: { ...owner.resource, handle } }, { ...owner.material, Arn_h: userHash });
  const roleHandle = c.handles.resource(role);
  expect(c.handles.expand(handle)?.text.length).toBe(128);
  expect(role.length).toBeGreaterThan(128);
  const pins = {
    handles: c.handles,
    keyed: c.keyed,
    principalIds: c.principalIds,
    arnOf,
    evidence: [long, key],
    events: [{ ...event, resources: [{ type: "AWS::IAM::Role", arn_h: roleHash, handle: roleHandle }] }],
  };
  const index = arnIndexOf(pins);
  expect(index.byHash.get(userHash)).toMatchObject({ arn: user, inventory: true });
  expect(index.byHandle.get(roleHandle)).toMatchObject({ arn: role, inventory: false });
  expect(index.scan.key(HUB, key.resource.stable_id_h)?.arn).toBe(user);
  const jewels = () => jewelsOfRun([long], c.handles, c.keyed, () => "admin", arnOf);
  expect(jewels().map((j) => j.arn)).toEqual([user]);
  names.set(userHash, `${user}2`);
  expect(arnIndexOf(pins).byHash.has(userHash)).toBe(false);
  expect(arnIndexOf(pins).scan.key(HUB, key.resource.stable_id_h)).toBeUndefined();
  expect(jewels()).toEqual([]);
  names.delete(userHash);
  expect(arnIndexOf(pins).byHash.has(userHash)).toBe(false);
  expect(jewels()).toEqual([]);
});

it("pins the CronJob cited by the finding only in the resident cluster", () => {
  const { a, index } = source();
  const target = {
    kind: "CronJob",
    cloud: "k8s",
    cluster_arn: CLUSTER_ARN,
    name: "daily-import",
    namespace: "imports",
    uid: "54000000-0000-4000-8000-000000000001",
  };
  const record = a.evidence.find((r) => r.volatile.uid === target.uid);
  const finding = a.findings.find((f) => f.rule_id === "V-031" && f.evidence.some((c) => c.ref === record?.eid));
  if (!record || !finding) throw new Error("missing CronJob finding");
  expect(index(finding, [record])).toEqual([target]);
  expect(index(finding, [{ ...record, volatile: { ...record.volatile, uid: POD_UID } }])).toEqual([]);
  const [resident, ecs, foreign] = observed;
  expect(Object.values(resident?.exact ?? {})).toContainEqual({ kind: "k8s.cronjob", target });
  for (const other of [ecs, foreign])
    expect(Object.values(other?.exact ?? {}).some((t) => t.kind === "k8s.cronjob")).toBe(false);
});

it("takes administrators from the full account and suppresses the census on incomplete coverage", () => {
  const c = compositionOf(result.artifacts);
  const { store } = caseWithPod();
  const index = runArnIndex(c);
  if (!index) throw Error("missing inventory");
  const arns = [...index.byHash.entries()].filter(([, r]) => r.inventory && r.account === HUB);
  const role = arns.find(([, r]) => r.type === "iam.role"),
    user = arns.find(([, r]) => r.type === "iam.user");
  if (!role || !user) throw Error("missing account principals");
  const tiers = new Map(
    arns.map(([h]) => [h, h === role[0] || h === user[0] ? ("admin" as const) : ("scoped" as const)]),
  );
  const data = { ...c, tiers };
  const found = adminCandidates(store, index, data).get(HUB);
  expect(found?.map((t) => t.arn).sort()).toEqual([role[1].arn, user[1].arn].sort());
  expect(adminCandidates({ ...store, coverage: { ...store.coverage, receipts: [] } }, index, data).has(HUB)).toBe(
    false,
  );
  const scoped = arns.find(([h]) => tiers.get(h) === "scoped");
  if (!scoped) throw new Error("missing non-administrator");
  const byHash = new Map(index.byHash);
  byHash.delete(scoped[0]);
  expect(adminCandidates(store, { ...index, byHash }, data).get(HUB)).toEqual(found);
  byHash.delete(role[0]);
  expect(adminCandidates(store, { ...index, byHash }, data).has(HUB)).toBe(false);
  tiers.delete(user[0]);
  expect(adminCandidates(store, index, data).has(HUB)).toBe(false);
});
