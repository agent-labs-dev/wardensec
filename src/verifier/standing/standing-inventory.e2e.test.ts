import { DescribeOrganizationCommand, ListAccountsCommand, OrganizationsClient } from "@aws-sdk/client-organizations";
import { mockClient } from "aws-sdk-client-mock";
import { describe, expect, it, vi } from "vitest";
import { fromLastModified } from "../../authority/kernel/clock.js";
import { fold } from "../../authority/kernel/fold.js";
import { a17ReadbackRecord } from "../../authority/kernel/genesiscarry.js";
import { ClientFactory } from "../../aws/clients.js";
import { RUN_ID } from "../../model/__fixtures__/samples.js";
import { createRequestHandler } from "../../net/http.js";
import { inventoryHash } from "../../rules/clauses/standing-inventory.js";
import { type OrgResolution, organizationObservation, resolveOrg } from "../../run/scope.js";
import { standingInventory } from "../../run/standing-inventory.js";
import { K1 } from "../../testing/defend-authority.js";
import { INSTALL_ID, VerifierWorld } from "../../testing/verifier-world.js";
import { DEFAULT_LIMITS } from "../judge/limits.js";
import { installationParams, scan } from "./__fixtures__/inventory.js";
import { delivered, MemorySlots } from "./__fixtures__/night.js";
import { ACCT, at, createRole, historyEvidence, INVENTORY, mallory } from "./__fixtures__/templates.js";
import { readStandingInventory, UNREAD_INVENTORY } from "./inventory.js";
import { evaluateManaged } from "./managed.js";
import { TEMPLATE_REGISTRY } from "./templates.js";

vi.mock("../../authority/kernel/data/license-keys.json", async () =>
  (await import("../../testing/license-keys.js")).testLicenseKeyModule(),
);

const management = "999999999999";
const coverage = {
  accounts: [ACCT],
  regions_by_account: { [ACCT]: ["us-east-1"] },
  unwatched: { accounts: [], regions: [], clusters: [] },
  receipts: [
    { account: ACCT, collector: "iam", region: "global", status: "OK" },
    { account: ACCT, collector: "lambda", region: "us-east-1", status: "OK" },
  ],
};
const composition = { keyed: inventoryHash, trails: {} };
async function resolve(denied: boolean) {
  const orgs = mockClient(OrganizationsClient);
  try {
    orgs
      .on(DescribeOrganizationCommand)
      .resolves({ Organization: { Id: "o-abcdef1234", MasterAccountId: management } });
    if (denied)
      orgs.on(ListAccountsCommand).rejects(
        Object.assign(new Error("AccessDeniedException"), {
          name: "AccessDeniedException",
          $fault: "client",
          $metadata: { httpStatusCode: 403 },
        }),
      );
    else orgs.on(ListAccountsCommand).resolves({ Accounts: [{ Id: ACCT, Status: "ACTIVE" }] });
    return await resolveOrg(
      new ClientFactory({ runId: RUN_ID, requestHandler: createRequestHandler({}) }),
      {
        kind: "hub",
        account: ACCT,
        partition: "aws",
        arn: `arn:aws:sts::${ACCT}:assumed-role/Wardensec-Hub-ReadOnly/scanner`,
        role_arn: `arn:aws:iam::${ACCT}:role/Wardensec-Hub-ReadOnly`,
        session_name: "scanner",
        identity_mode: "pod-identity",
        sts_region: "us-east-1",
        credentials: undefined,
      },
      "none",
    );
  } finally {
    orgs.restore();
  }
}

function estate(held?: "account") {
  const w = new VerifierWorld({ params: installationParams, witness: false, held });
  const { L } = w;
  const state = () =>
    fold(
      L.input({ commitments: { ...L.input().commitments, a17_readback: a17ReadbackRecord(w.genesisSha256) } }),
      L.now(),
    );
  const event = createRole(mallory(), "backdoor");
  const now = Date.parse(at(0)) + 60_000;
  L.wait(now - 2 * 3600_000 - L.t);
  const sign = () => {
    const id = "T2-fresh-identity";
    const t = TEMPLATE_REGISTRY.find((e) => e.ok && e.template.id === id);
    if (!t?.ok) throw Error("missing T2");
    const iso = (ms: number) => new Date(ms).toISOString().replace(/\.\d{3}Z$/, "Z");
    L.put(
      "defend.order",
      K1,
      {
        subtype: "managed",
        template: { id, version: 1, sha256: t.sha256, release: "0.3.0-alpha.3" },
        scope: { accounts: [ACCT], regions: ["us-east-1"] },
        exclude: { principals: [], paths: [] },
        protect: [],
        origin: { mode: "never" },
        caps: { per_hour: 30, per_activation: 10, live: 30 },
        class: "standard",
        box_s: 3600,
        undo: "box_end",
        not_before: iso(L.t),
        rehearse_until: iso(L.t),
        expires: iso(L.t + 20 * 86_400_000),
      },
      { key: w.key, created: L.t },
    );
    L.wait(now - L.t);
  };
  return { w, state, sign, now, event };
}

describe("a complete hub scan through the standing verifier", () => {
  it.each([
    { denied: true, preOrder: false },
    { denied: false, preOrder: true },
    { denied: true, preOrder: true },
  ])(
    "fires the first eligible T2 creation (directory denial $denied, pre-order scan $preOrder)",
    async ({ denied, preOrder }) => {
      const org = await resolve(denied);
      if (denied)
        expect(org).toMatchObject({
          mode: "member",
          issues: [],
          errors: [{ api: "organizations:ListAccounts", code: "AccessDeniedException", count: 1 }],
        });
      const { w, state, sign, now, event } = estate();
      if (!preOrder) sign();
      const before = state();
      expect(before.defend_orders).toHaveLength(preOrder ? 0 : 1);
      const standing = standingInventory(before, org, [], composition, coverage);
      expect(standing).toMatchObject({ management, consumers: [] });
      const { accounts } = scan(
        w,
        w.L.t,
        {},
        { standing, coverage: { ...coverage, organization: organizationObservation({ org, hub_account: ACCT }) } },
      );
      if (preOrder) {
        w.L.wait(60_000);
        sign();
      }
      const current = state();
      const [signed] = current.defend_orders;
      if (signed?.order.subtype !== "managed") throw Error("missing signed managed order");
      const read = (s = current) =>
        readStandingInventory(w.aws().s3, w.state.name, `wardensec/${INSTALL_ID}/`, s, accounts, now);
      const inv = await read();
      expect(inv?.judge.management_account).toEqual(management);
      const result = await evaluateManaged(
        delivered(event),
        {
          order: signed.order,
          order_hash: signed.body_sha256,
          effective_at: signed.effective_at,
          reviewed_at: null,
          now_ms: now,
          at: fromLastModified(now),
          judge: {
            ...(inv?.judge ?? UNREAD_INVENTORY),
            crown_jewel_accounts: [],
            judge_class: "standard",
            plan_marks: [],
          },
          defend_accounts: accounts,
          protected_ids: [],
          defend_role_arns: [],
          limits: DEFAULT_LIMITS,
          facts: { inventory: INVENTORY, history: historyEvidence(event), burst: null },
          creations: [],
          used: () => false,
          live: [],
        },
        new MemorySlots(),
      );
      expect(result).toMatchObject({
        outcome: "fire",
        fire: [{ role: "offspring", action: "aws.iam.role.quarantine" }],
      });
      const params = current.install_records.params.map((p) =>
        p.name === "TrailLogGroupName" ? { ...p, value_sha256: inventoryHash("changed") } : p,
      );
      expect(await read({ ...current, install_records: { ...current.install_records, params } })).toBeNull();
    },
  );

  it("refuses any other directory fault, management ambiguity, wider scope or incomplete local scan", async () => {
    const org = await resolve(true);
    const state = estate().state();
    const errors = org.errors;
    const changes: Partial<OrgResolution>[] = [
      { configured: "auto" },
      { mode: "management" },
      { org_id: null },
      { management_account: null },
      { management_account: ACCT },
      { management_account: "bad" },
      { api_calls: 3 },
      { partial_accounts: [{ id: ACCT, status: "ACTIVE" }] },
      { issues: [{ code: "COVERAGE_GAP", detail: "gap" }] },
      { errors: [...errors, ...errors] },
      { errors: errors.map((e) => ({ ...e, count: 2 })) },
      { errors: errors.map((e) => ({ ...e, code: "ThrottlingException" })) },
      { errors: errors.map((e) => ({ ...e, api: "organizations:DescribeOrganization" })) },
    ];
    for (const change of changes)
      expect(standingInventory(state, { ...org, ...change }, [], composition, coverage)).toBeUndefined();
    expect(standingInventory(estate("account").state(), org, [], composition, coverage)).toBeUndefined();
    expect(
      standingInventory(state, org, [], composition, { ...coverage, receipts: coverage.receipts.slice(1) }),
    ).toBeUndefined();
    expect(
      standingInventory(state, org, [], composition, { ...coverage, unwatched: { regions: [{ account: ACCT }] } }),
    ).toBeUndefined();
  });
});
