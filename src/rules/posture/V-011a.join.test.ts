import { OrganizationsClient } from "@aws-sdk/client-organizations";
import { mockClient } from "aws-sdk-client-mock";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { HUB_ACCOUNT, makeCtx } from "../../collectors/aws/__fixtures__/context.js";
import {
  happyOrgsMocks,
  ORG_ID,
  OU_ID,
  offlineOrgsClients,
  RCP_ID,
  ROOT_ID,
  SCP_ID,
} from "../../collectors/aws/__fixtures__/orgs.js";
import { collectOrgs } from "../../collectors/aws/orgs.js";
import type { RawPage } from "../../collectors/aws/types.js";
import { type EvidenceRecord, type EvidenceSource, sha256Hex } from "../../model/index.js";
import { keyedHasher, seededRng } from "../../normalise/__fixtures__/ctx.js";
import { type NormaliseContext, normaliseEvidence } from "../../normalise/evidence.js";
import { HandleTable } from "../../normalise/handles.js";
import { finishOrgs, isOrgsApi, ORGS_PAGE_HANDLERS, orgsJoinState } from "../../run/pages/orgs.js";
import type { KindItem } from "../../run/pages.js";
import { baseInput, REGION, RUN_ID, receipt } from "../__fixtures__/estate.js";
import { spokeReceipts } from "../__fixtures__/V-011a.js";
import { buildRuleCtx, RuleCtxInput } from "../ctx.js";
import { runEngine } from "../engine.js";
import { TITLES, V011A } from "./V-011a.js";

// The producer → consumer join V-011a depends on: the orgs collector streams the example organisation, the orgs arm
// joins roots, policies and targets, the normaliser keeps the policy documents as trusted structure, and the rule reads
// that shape. The example organisation pins the RCP at the root, keeps its tamper SCP on an OU and is managed by the
// hub account.

const orgs = mockClient(OrganizationsClient);

function absorb(state: ReturnType<typeof orgsJoinState>, p: RawPage): KindItem[] {
  const body = p.body;
  if (typeof body !== "object" || body === null || Array.isArray(body)) return [];
  return isOrgsApi(p.source.api) ? ORGS_PAGE_HANDLERS[p.source.api](state, body, p) : [];
}

function normaliseCtx(source: EvidenceSource, observed_at: string, handles: HandleTable): NormaliseContext {
  return {
    run_id: RUN_ID,
    account: source.account,
    region: source.region,
    observed_at,
    source: { api: source.api, page: source.page, response_sha256: source.response_sha256, request: source.request },
    keyed: keyedHasher(),
    handles,
  };
}

async function collectedRecords(handles: HandleTable): Promise<EvidenceRecord[]> {
  happyOrgsMocks(orgs);
  const { ctx, sink, pages } = makeCtx({ account: HUB_ACCOUNT });
  const r = await collectOrgs(ctx, { clients: offlineOrgsClients() }, sink, { mode: "management" });
  expect(r.receipt.status).toBe("OK");
  const state = orgsJoinState();
  const items = [...pages.flatMap((p) => absorb(state, p)), ...finishOrgs(state)];
  const out: EvidenceRecord[] = [];
  for (const item of items) {
    const n = normaliseEvidence(item.kind, item.raw, normaliseCtx(item.source, item.observed_at, handles));
    expect(n.ok, `${item.kind}: ${n.ok ? "" : n.detail}`).toBe(true);
    if (n.ok) out.push(n.record);
  }
  return out;
}

describe("V-011a on collector output", () => {
  beforeEach(() => orgs.reset());
  afterEach(() => orgs.reset());

  it("collectOrgs → orgs arm → normaliseEvidence → V-011a reads the root RCP pin, the OU-only SCP and the management hub", async () => {
    const handles = new HandleTable({ rng: seededRng(11) });
    const records = await collectedRecords(handles);
    expect(records.filter((r) => r.kind === "orgs.organization")).toHaveLength(1);
    expect(records.filter((r) => r.kind === "orgs.policy")).toHaveLength(3);

    // One instance in the management account, normalised the same way.
    const instance = normaliseEvidence(
      "ec2.instance",
      {
        InstanceId: "i-0123456789abcdef0",
        InstanceType: "m6g.large",
        State: { Code: 16, Name: "running" },
        LaunchTime: "2026-03-01T00:00:00Z",
        MetadataOptions: { HttpTokens: "required", HttpPutResponseHopLimit: 1, HttpEndpoint: "enabled" },
      },
      normaliseCtx(
        {
          api: "ec2:DescribeInstances",
          account: HUB_ACCOUNT,
          region: REGION,
          page: 1,
          response_sha256: sha256Hex("ec2"),
          request: {},
        },
        "2026-09-08T06:00:00.000Z",
        handles,
      ),
    );
    expect(instance.ok).toBe(true);
    if (!instance.ok) return;

    const data = RuleCtxInput.parse(
      baseInput({
        run: { run_id: RUN_ID, hub_account: HUB_ACCOUNT },
        receipts: [receipt("orgs", { account: HUB_ACCOUNT }), ...spokeReceipts(HUB_ACCOUNT)],
        regions_by_account: { [HUB_ACCOUNT]: [REGION] },
        evidence: [...records, instance.record],
      }),
    );
    const out = runEngine([V011A], buildRuleCtx(data), "detect");
    expect(out.errors).toEqual([]);
    expect(out.rejected).toEqual([]);
    expect(out.findings.map((f) => f.facts.clause).sort()).toEqual([
      "management_scanner",
      "management_workloads",
      "scp_tamper_deny",
    ]);

    const scp = out.findings.find((f) => f.facts.clause === "scp_tamper_deny");
    expect(scp).toMatchObject({
      title: TITLES.scp_tamper_deny,
      account: HUB_ACCOUNT,
      region: "global",
      severity: { floor: "high", assigned: "high" },
      facts: {
        scp_type_enabled: true,
        scp_count: 2,
        scp_root_count: 1,
        scp_missing_actions: 13,
        scp_below_root_only: 4,
        scp_conditional_only: 0,
        scp_denies_ec2_modify_instance_metadata_options: false,
        management_account_observed: true,
      },
    });
    const hosts = out.findings.find((f) => f.facts.clause === "management_workloads");
    expect(hosts?.facts).toMatchObject({ ec2_instances: 1, workloads: 1, hub_in_management: true });
    expect(out.findings.find((f) => f.facts.clause === "management_scanner")?.account).toBe(HUB_ACCOUNT);

    // The keyed policy/root ids and every quarantined name stay out of the findings.
    const serialised = JSON.stringify(out.findings);
    const quarantined = [
      ORG_ID,
      ROOT_ID,
      OU_ID,
      SCP_ID,
      RCP_ID,
      "DenyDetectionTamper",
      "EnforceOrgIdentities",
      "Workloads",
    ];
    for (const raw of quarantined) expect(serialised).not.toContain(raw);
  });
});
