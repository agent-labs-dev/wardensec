import { createHash } from "node:crypto";
import { describe, expect, it, vi } from "vitest";
import { evaluate, type Policy } from "../../../tools/defend-iam.js";
import { INSTALL_VALUES, sizedTemplateDocs } from "../../../tools/policy-docs.js";
import { UNREAD_RETURNS } from "../../applier/__fixtures__/returns.js";
import type { ApplierPorts } from "../../applier/apply.js";
import { outcomeBytes, readOutcome } from "../../applier/outcome.js";
import { applyDeploymentRequest } from "../../applier/request.js";
import { canon } from "../../authority/kernel/canon.js";
import { formatUtcSeconds } from "../../authority/kernel/clock.js";
import { fold } from "../../authority/kernel/fold.js";
import { keeperMemberDeployment } from "../../gate/keeper-deployments.js";
import { peerScopeOpenings } from "../../install/approval-scopes.js";
import {
  type DeploymentIntent,
  deploymentIntentSetSha256,
  deploymentIntentSha256,
} from "../../install/deployment-intent.js";
import { type DeploymentReview, MEMBER_REVIEW_BYTES } from "../../install/deployment-review.js";
import { memberExecutionOrder } from "../../install/member-deployment-scope.js";
import { readMemberState } from "../../install/member-deployment-state.js";
import { canonTemplate } from "../../release/canon.js";
import type { VerifiedRelease } from "../../release/verify.js";
import { ACCOUNT, DAY, keeperId, Ledger, newKey } from "../../testing/authority-ledger.js";
import { defendTestLicense } from "../../testing/license-keys.js";
import { ALICE, consoleHarness } from "../__fixtures__/signing.js";
import { SignOutcomes } from "./decide.js";
import { AUTHORITY_DRAFT_FORM } from "./draft.js";
import {
  draftedProtection,
  omittedInDraft,
  prepareMemberScopeReview,
  protectionRefusalWords,
} from "./member-deployment.js";

vi.mock("../../authority/kernel/data/license-keys.json", async () =>
  (await import("../../testing/license-keys.js")).testLicenseKeyModule(),
);
const digest = (bytes: Uint8Array) => createHash("sha256").update(bytes).digest("hex");
const repo = { account: ACCOUNT, region: "eu-west-1", installId: "abcdefgh" };
const member = "222233334444";
const id = "wardensec-member-defend:01234567-0000-0000-0000-000000000001";
const file = "wardensec-member-defend.yaml";
const releaseSha = "a".repeat(64);
const codeSha = "b".repeat(64);
const parameters = {
  InstallId: repo.installId,
  HubAccountId: ACCOUNT,
  HubRegion: repo.region,
  DefendEnabled: "yes",
  MemberExecutionRoleName: "Wardensec-MemberExec",
  FencePolicyArn: `arn:aws:iam::${member}:policy/wardensec/Wardensec-Defend-Fence-${repo.installId}`,
  FenceWriterSignedKey: `member-code/${"c".repeat(64)}`,
  FenceWriterSignedVersion: "pinned-version",
};
const template = Buffer.from(
  JSON.stringify({
    Parameters: Object.fromEntries(Object.keys(parameters).map((key) => [key, { Type: "String" }])),
    Resources: {},
  }),
);
const canonSha = digest(canonTemplate(template));
const release = {
  release_sha256: releaseSha,
  text: {
    files: [
      { name: file, sha256: digest(template), bytes: template.length },
      { name: "wardensec-fence-writer.zip", sha256: codeSha },
    ],
    canon: [{ name: file, sha256: canonSha }],
  },
} as unknown as VerifiedRelease;

function fixture(licensed = false) {
  const ledger = new Ledger();
  const key = newKey(keeperId(1));
  ledger.genesis([key], undefined, licensed ? { license: defendTestLicense(ACCOUNT, ledger.t - DAY) } : {});
  const input = () =>
    ledger.input({
      trust: { models: [], release: { release_sha256: releaseSha, kernel_sha256: "b".repeat(64) } },
    });
  const cfn = {
    describeStackSet() {
      return Promise.resolve({
        id,
        arn: `arn:aws:cloudformation:${repo.region}:${ACCOUNT}:stackset/${id}`,
        name: "wardensec-member-defend",
        status: "ACTIVE",
        template: template.toString(),
        permissionModel: "SELF_MANAGED",
        administrationRole: `arn:aws:iam::${ACCOUNT}:role/Wardensec-MemberAdmin`,
        executionRole: "Wardensec-MemberExec",
        tags: [{ key: "wardensec:member-executor", value: repo.installId }],
        parameters: Object.entries(parameters).map(([key, value]) => ({ key, value })),
      });
    },
    listStackInstances: () =>
      Promise.resolve({
        next: null,
        items: [repo.region, "us-east-1"].map((region) => ({
          account: member,
          region,
          status: "CURRENT",
        })),
      }),
    describeStackInstance: () => Promise.resolve({ status: "CURRENT", overrides: {} }),
  };
  const reviews = new Map<string, Uint8Array>();
  const stage = (r: DeploymentReview) => {
    const bytes = Buffer.from(canon(r.intents));
    expect(bytes.length).toBeLessThan(MEMBER_REVIEW_BYTES);
    reviews.set(r.commitment, bytes);
    return Promise.resolve();
  };
  const read = (commitment: string) => Promise.resolve(reviews.get(commitment) ?? null);
  const state = () => fold(input(), ledger.now());
  const change = { kind: "defend.disable", fields: {} } as const;
  return {
    ledger,
    key,
    input,
    cfn,
    read,
    reviews,
    state,
    change,
    stage,
    prepare: () => prepareMemberScopeReview(cfn, repo, release, state(), change, stage),
  };
}

describe("the protections a Turn on review shows", () => {
  const role = (name: string) => `arn:aws:iam::${ACCOUNT}:role/${name}`;
  const GONE = { arn: role("deleted"), unique_id: "AROAEXAMPLEDELETED01" };
  const LIVE = { arn: role("operator"), unique_id: "AROAEXAMPLEOPERATOR1" };
  const state = { defend: { on: null, off_by: "d".repeat(64), pending: [] }, install: { hub_account_id: ACCOUNT } };
  const show = (settings: Record<string, unknown>, principals: Record<string, string>) => {
    const draft = {
      classes: ["identity"],
      scope: { accounts: [ACCOUNT], clusters: [] },
      hold: [{ account_id: ACCOUNT, mode: "account" }],
      release_keyset_sha256: "9".repeat(64),
      settings,
      principals,
    } as never;
    const drafted = draftedProtection(state as never, draft, draft);
    return { drafted, omitted: omittedInDraft(state as never, JSON.stringify(draft)) };
  };

  it.each(["breakglass", "deploy_assumers"])("finds a deleted or recreated %s role missing", (field) => {
    const settings = { [field]: [GONE], protected_add: [GONE.unique_id] };
    // The same ARN under a new unique id is another role.
    for (const principals of [{}, { AROAEXAMPLERECREATED: GONE.arn }] as Record<string, string>[]) {
      const { drafted, omitted } = show(settings, principals);
      expect(drafted).toMatchObject({ refusal: "GATE_PARAM_NOT_READ", verified: null });
      expect(omitted).toEqual([GONE.unique_id, GONE.arn]);
      if (!("refusal" in drafted)) throw new Error("not refused");
      expect(protectionRefusalWords(drafted)).toContain(GONE.unique_id);
    }
    const kept = show({ ...settings, protected_add: [GONE.unique_id, LIVE.unique_id] }, { [LIVE.unique_id]: LIVE.arn });
    expect(kept.omitted).toEqual([GONE.unique_id]);
    expect(kept.drafted).toMatchObject({ omitted: [GONE.unique_id] });
    expect(show(settings, { [GONE.unique_id]: GONE.arn }).omitted).toEqual([]);
  });
});

describe("a standalone member deployment on the adopted release", () => {
  it("rejects malformed scope fields before staging any deployment review", async () => {
    const f = fixture(true);
    const stage = vi.fn(f.stage);
    await expect(
      prepareMemberScopeReview(f.cfn, repo, release, f.state(), { kind: "defend.enable", fields: {} }, stage),
    ).rejects.toThrow("The submitted fields do not define a valid Defend scope.");
    expect(stage).not.toHaveBeenCalled();
  });
  it("drafts Settings Turn on through the installed identity and Console boundary", { timeout: 120_000 }, async () => {
    const docs = sizedTemplateDocs();
    const identity = docs.find(
      (d) => d.template === "hub" && JSON.stringify(d.doc).includes('"Sid":"MemberDeploymentRead"'),
    )?.doc as Policy;
    const boundary = docs.find((d) => d.logicalId === "ConsoleBoundary")?.doc as Policy;
    const resource = String(
      [identity.Statement].flat().find((s) => s.Sid === "MemberDeploymentRead")?.Resource,
    ).replace(/\*$/, id.split(":")[1] as string);
    const principal = `arn:aws:iam::${resource.split(":")[4]}:role/Wardensec-Console`;
    const endpoint = (INSTALL_VALUES.VPCE_IDS as string[])[0] as string;
    const check = (action: string, arn = resource, vpce = endpoint) =>
      evaluate(
        { identity: [identity], boundary },
        {
          principal,
          action: `cloudformation:${action}`,
          resource: arn,
          context: { "aws:PrincipalArn": principal, "aws:SourceVpce": vpce, "aws:ViaAWSService": "false" },
        },
      ).verdict;
    for (const action of ["DescribeStackSet", "DescribeStackInstance", "ListStackInstances"])
      expect(check(action, resource, "vpce-0ffffffffffffffff")).toBe("explicit deny");
    for (const action of ["DescribeStackSet", "DescribeStackInstance"])
      expect(check(action, resource.replace("member-defend:", "other:"))).not.toBe("allow");
    const f = fixture(true);
    const cfn = {
      describeStackSet: () => {
        expect(check("DescribeStackSet")).toBe("allow");
        return f.cfn.describeStackSet();
      },
      listStackInstances: () => {
        expect(check("ListStackInstances")).toBe("allow");
        return f.cfn.listStackInstances();
      },
      describeStackInstance: () => {
        expect(check("DescribeStackInstance")).toBe("allow");
        return f.cfn.describeStackInstance();
      },
    };
    const h = await consoleHarness();
    h.clock.now = new Date(f.ledger.t);
    h.deps.config.installedScanner = true;
    h.deps.authority = {
      fold: async () => f.state(),
      invoke: () => Promise.reject(Error("unexpected submission")),
      keeperOf: () => f.key.keeper,
      outcomes: new SignOutcomes(),
      reviewMemberDeployment: (state, change) => prepareMemberScopeReview(cfn, repo, release, state, change, f.stage),
    };
    const result = await h.post(
      ALICE,
      "/authority/defend.enable/draft",
      { defend_form: "1", defend_class: "identity", note: "Enable the approved scope." },
      AUTHORITY_DRAFT_FORM,
    );
    expect(result.status).toBe(200);
    expect(result.body).toContain("/warrant#");
    expect(f.reviews.size).toBe(1);
  });
  it("reviews a matching member and binds its no-change evidence to this approval", async () => {
    const f = fixture();
    const state = f.state();
    const selected = await prepareMemberScopeReview(
      f.cfn,
      repo,
      release,
      {
        ...state,
        defend: {
          ...state.defend,
          on: { signed_scope: { accounts: [member] } },
        },
      },
      { kind: "policy.change", fields: {}, afterWatch: { mode: "only", accounts: [ACCOUNT, member] } },
      f.stage,
    );
    if (!selected?.apply) throw new Error("missing signed no-change member plan");
    const intents = JSON.parse(Buffer.from((await f.read(selected.apply)) ?? []).toString()) as DeploymentIntent[];
    expect(intents).toHaveLength(2);
    const intent = intents[0];
    if (!intent) throw new Error("missing reviewed member tuple");
    expect(intent.parameters.DefendEnabled).toBe("yes");
    const first = "1".repeat(64);
    const later = "2".repeat(64);
    const result = outcomeBytes(first, intent, 3, id, null, canonSha);
    await expect(readOutcome(f.cfn as never, first, intent, result)).resolves.toBe("already-current");
    await expect(readOutcome(f.cfn as never, later, intent, result)).resolves.toBe("pending");
  });

  it.each(["ecs", "eks"])("keeps automatic expiry for 129 enrolled instances on %s", async (hosting) => {
    const f = fixture(),
      accounts = Array.from({ length: 129 }, (_, i) => String(i + 1).padStart(12, "0"));
    const cfn = {
      ...f.cfn,
      listStackInstances: () =>
        Promise.resolve({
          next: null,
          items: accounts.map((account) => ({ account, region: repo.region, status: "CURRENT" })),
        }),
      describeStackInstance: (_id: string, account: string) =>
        Promise.resolve({
          status: "CURRENT",
          overrides: {
            FencePolicyArn: `arn:aws:iam::${account}:policy/wardensec/Wardensec-Defend-Fence-${repo.installId}`,
          },
        }),
    };
    const state = {
      ...f.state(),
      defend: {
        on: { signed_scope: { accounts: accounts.slice(0, 1), clusters: hosting === "eks" ? ["cluster"] : [] } },
      },
    };
    const ref = await prepareMemberScopeReview(
      cfn,
      repo,
      release,
      state,
      {
        kind: "policy.change",
        fields: { expires: formatUtcSeconds(f.ledger.t + 4 * DAY) },
        afterWatch: { mode: "only", accounts: [ACCOUNT] },
      },
      f.stage,
    );
    if (!ref?.apply || !ref.expiry) throw Error("missing apply or expiry commitment");
    const union = new Set<string>();
    for (const commitment of [ref.apply, ref.expiry]) {
      const bytes = await f.read(commitment);
      if (!bytes) throw Error("review missing");
      const intents = JSON.parse(Buffer.from(bytes).toString()) as DeploymentIntent[];
      expect(intents).toHaveLength(129);
      const hashes = intents.map(deploymentIntentSha256);
      expect(deploymentIntentSetSha256(hashes)).toBe(commitment);
      const other = commitment === ref.apply ? ref.expiry : ref.apply;
      const signed = { member_deployment: { apply: ref.apply, expiry: ref.expiry } };
      const relayed = await peerScopeOpenings(signed, hashes, releaseSha, async (key) => {
        expect(key).toBe(other);
        const peer = await f.read(key);
        if (!peer) throw Error("missing peer review");
        return peer;
      });
      expect(relayed.map(deploymentIntentSetSha256)).toEqual([other]);
      await expect(peerScopeOpenings(signed, hashes, releaseSha, async () => bytes)).rejects.toThrow(
        "signed commitment",
      );
      for (const hash of hashes) union.add(hash);
    }
    expect(union.size).toBe(258);
  });
  it("commits separately to a timed Watch scope change and the exact expiry transition", async () => {
    const f = fixture();
    const state = f.state();
    const active = {
      ...state,
      defend: {
        ...state.defend,
        on: {
          signed_scope: { accounts: [member], clusters: [] },
        },
      },
    };
    const selected = await prepareMemberScopeReview(
      f.cfn,
      repo,
      release,
      active,
      {
        kind: "policy.change",
        fields: { expires: formatUtcSeconds(f.ledger.t + 4 * DAY) },
        afterWatch: { mode: "only", accounts: [ACCOUNT] },
      },
      f.stage,
    );
    expect(selected?.apply).not.toBeNull();
    expect(selected?.expiry).not.toBeNull();
    expect(selected?.apply).not.toEqual(selected?.expiry);
    if (!selected?.apply || !selected.expiry) throw new Error("missing change or expiry commitment");
    const first = JSON.parse(Buffer.from((await f.read(selected.apply)) ?? []).toString()) as DeploymentIntent[];
    const revert = JSON.parse(Buffer.from((await f.read(selected.expiry)) ?? []).toString()) as DeploymentIntent[];
    const regions = (intents: DeploymentIntent[]) =>
      memberExecutionOrder(intents).map(({ target }) => target.kind === "member-instances" && target.instance_region);
    expect(regions(first)).toEqual([repo.region, "us-east-1"]);
    expect(regions(revert)).toEqual(["us-east-1", repo.region]);
    const after = first[0];
    if (!after || !revert[0]) throw new Error("no staged transition");
    expect(after.parameters.DefendEnabled).toBe("no");
    expect(revert[0].parameters.DefendEnabled).toBe("yes");
    const held = await readMemberState(
      {
        ...f.cfn,
        describeStackInstance: () => Promise.resolve({ status: "CURRENT", overrides: after.parameters }),
      },
      revert[0],
      canonSha,
      true,
    );
    expect(held?.before).toBe(revert[0].before_sha256);
  });

  it("prepares both Regions and applies only the exact person-signed tuples, with no adoption change", async () => {
    const f = fixture();
    const ref = await f.prepare();
    expect(ref).toMatchObject({
      release_sha256: releaseSha,
      apply: expect.stringMatching(/^[0-9a-f]{64}$/),
      expiry: null,
    });
    const approved = f.ledger.put("defend.disable", f.key.keeper, { member_deployment: { ...ref } }, { key: f.key });
    f.ledger.wait(4 * DAY);
    const latest = await keeperMemberDeployment(f.state(), f.input(), f.ledger.now().early, f.read);
    expect(latest?.approvalSha256).toBe(approved.body_sha256);
    const intents = latest?.review.intents ?? [];
    expect(
      intents.map((plan) => plan.target.kind === "member-instances" && plan.target.instance_region).sort(),
    ).toEqual([repo.region, "us-east-1"].sort());
    const plan = intents[0];
    if (!plan) throw new Error("missing signed member deployment");
    expect(plan.parameters).toEqual({ ...parameters, DefendEnabled: "no" });
    expect(plan.code).toEqual({ FenceWriterFunction: codeSha });
    const apply = vi
      .fn<ApplierPorts["apply"]>()
      .mockImplementation(async (intent, _template, stillApproved, approval) => {
        expect(approval.memberScopeOnly).toBe(true);
        expect(await readMemberState(f.cfn, intent, canonSha, true)).toMatchObject({ before: intent.before_sha256 });
        return (await stillApproved()) ? "applied" : "refused";
      });
    const ports = {
      account: ACCOUNT,
      installId: repo.installId,
      readLedger: () => Promise.resolve({ input: f.input(), now: f.ledger.now() }),
      returns: UNREAD_RETURNS,
      verifiedRelease: () => Promise.resolve(release),
      template: () => Promise.resolve({ bytes: template, version: "pinned" }),
      verifiedCode: () => Promise.resolve(plan.code),
      pagerRefusal: async () => null,
      claim: async (_intent: DeploymentIntent, _hash: string, run: () => Promise<void>) => {
        await run();
        return "applied" as const;
      },
      apply,
    };
    const request = (
      intent: DeploymentIntent,
      sha = approved.body_sha256,
      hashes = intents.map(deploymentIntentSha256),
    ) =>
      applyDeploymentRequest(ports, {
        op: "apply",
        approval_sha256: sha,
        intent_hashes: hashes,
        intent: canon(intent),
      });
    await expect(request(plan)).resolves.toEqual({ ok: true });
    await expect(request({ ...plan, parameters: { ...plan.parameters, DefendEnabled: "yes" } })).resolves.toMatchObject(
      { ok: false },
    );
    if (plan.target.kind !== "member-instances") throw new Error("invalid member target");
    await expect(request({ ...plan, target: { ...plan.target, accounts: [ACCOUNT] } })).resolves.toMatchObject({
      ok: false,
    });
    const altered = { ...plan, parameters: { ...plan.parameters, FenceWriterSignedVersion: "replacement" } };
    await expect(request(altered)).resolves.toMatchObject({ ok: false });
    await expect(request(altered, approved.body_sha256, [deploymentIntentSha256(altered)])).resolves.toMatchObject({
      ok: false,
    });
    const unsigned = f.ledger.put("defend.disable", f.key.keeper, { member_deployment: { ...ref } }, { refused: true });
    f.ledger.wait(4 * DAY);
    await expect(request(plan, unsigned.body_sha256)).resolves.toMatchObject({ ok: false });
    expect(apply).toHaveBeenCalledTimes(1);
    expect(await readMemberState(f.cfn, altered, canonSha, true)).toBeNull();
    const withoutPlan = f.ledger.put("defend.disable", f.key.keeper, {}, { key: f.key });
    f.ledger.wait(4 * DAY);
    await expect(request(plan, withoutPlan.body_sha256)).resolves.toMatchObject({ ok: false });
    await expect(request(plan)).resolves.toMatchObject({ ok: false });
  });
});
