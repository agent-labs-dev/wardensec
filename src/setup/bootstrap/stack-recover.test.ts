import { readdirSync, readFileSync } from "node:fs";
import { join, relative } from "node:path";
import { describe, expect, it, vi } from "vitest";
import { WindowWorld } from "../../install/__fixtures__/deploy-window.js";
import { inRegion } from "../../install/aws.js";
import { AwsCallError, type AwsCaller } from "../../install/aws-call.js";
import { deploymentTemplateLocation } from "../../install/deployment-intent.js";
import { memberAuditName, WATCH_RULES } from "../../install/regional-audit.js";
import { verifiedWith } from "../__fixtures__/verified.js";
import { regionalAuditIntent } from "../audit-regions.js";
import { failedInitialStackLines } from "../execute.js";
import { formatRegionalAuditLines, reconcileApprovedRegionalAudit } from "../regional-audit-run.js";
import { setupSessionWindow } from "../session.js";
import { memoryChangeSetReceipts } from "./change-set-receipts.js";
import { type BootstrapDeploymentScope, bootstrapStackOps } from "./deployment.js";
import { bootstrapStack } from "./index.js";
import {
  recoverOwnedEmptyOrFailedStack,
  recoverToken,
  type StackRecoverTarget,
  standingShellLines,
  verifyStackOwnershipForRecovery,
} from "./stack-recover.js";

// One stack Warden itself left empty or failed is cleared alone and the approved run goes on, for each of the three
// kinds of stack; anything it cannot prove holds
// in Warden's own words and is never deleted.

const ACCOUNT = "111122223333";
const uuid = (n: number) => `00000000-0000-0000-0000-${String(n).padStart(12, "0")}`;
const arnOf = (region: string, stack: string, n: number) =>
  `arn:aws:cloudformation:${region}:${ACCOUNT}:stack/${stack}/${uuid(n)}`;
const DEPLOY = `arn:aws:iam::${ACCOUNT}:role/Wardensec-Deploy`;

interface Fake {
  id: string;
  name: string;
  region: string;
  status: string;
  role?: string;
  tags?: Record<string, string>;
  resources: { id: string; status: string }[];
  changeSets: { id: string; name: string; status: string; exec: string; params: Record<string, string> }[];
  params: Record<string, string>;
}

interface WorldOptions {
  /** CloudFormation accepts the delete and never carries it out: the stack reads back as it was. */
  ignoreDelete?: boolean;
  /** Every page after the first of ListStackResources fails. */
  failPage2?: boolean;
  /** DescribeStacks by name fails. */
  failDescribe?: boolean;
  invalidDeleteRead?: boolean;
  denyDelete?: boolean;
  failListChangeSets?: boolean;
  /** The rows each new change set proposes. */
  rows?: readonly { id: string; type: string }[];
}

function world(home: string, o: WorldOptions = {}) {
  const stacks: Fake[] = [];
  const calls: { action: string; region: string; input: Record<string, unknown> }[] = [];
  let n = 100;
  const notFound = (action: string, detail: string) =>
    new AwsCallError("cloudformation", action, "ValidationError", 400, detail);
  const origins = new Map<string, string>();
  const byArn = (arn: unknown) => stacks.find((s) => s.id === arn);
  const live = (name: unknown, region: string) =>
    stacks.find((s) => s.name === name && s.region === region && s.status !== "DELETE_COMPLETE");
  const find = (ref: unknown, region: string) => (String(ref).startsWith("arn:") ? byArn(ref) : live(ref, region));
  const add = (f: Omit<Fake, "resources" | "changeSets" | "params"> & Partial<Fake>) => {
    const made: Fake = { resources: [], changeSets: [], params: {}, ...f };
    stacks.push(made);
    return made;
  };
  const describeOut = (s: Fake) => ({
    StackId: s.id,
    StackName: s.name,
    StackStatus: s.status,
    ...(s.role === undefined ? {} : { RoleARN: s.role }),
    Parameters: Object.entries(s.params).map(([ParameterKey, ParameterValue]) => ({ ParameterKey, ParameterValue })),
    ...(s.tags === undefined ? {} : { Tags: Object.entries(s.tags).map(([Key, Value]) => ({ Key, Value })) }),
  });
  const aws: AwsCaller = {
    call(service, action, input, output, opts) {
      const region = opts?.region ?? home;
      calls.push({ action, region, input: { ...input } });
      const answer = (body: unknown) => Promise.resolve(output.parse(body));
      if (service !== "cloudformation") return Promise.reject(new Error(`unexpected ${service}:${action}`));
      switch (action) {
        case "DescribeStacks": {
          if (o.invalidDeleteRead && calls.some((c) => c.action === "DeleteStack"))
            return Promise.reject(notFound(action, "Invalid StackName"));
          if (o.failDescribe && !String(input.StackName).startsWith("arn:"))
            return Promise.reject(new AwsCallError("cloudformation", action, "Throttling", 400));
          const s = find(input.StackName, region);
          // The caller sees the client's normalised detail for CloudFormation's "Stack with id ... does not exist".
          if (s === undefined) return Promise.reject(notFound(action, "Stack does not exist"));
          return answer({ Stacks: [describeOut(s)] });
        }
        case "ListStackResources": {
          const s = find(input.StackName, region);
          if (s === undefined) return Promise.reject(notFound(action, "Stack does not exist"));
          const at = input.NextToken === undefined ? 0 : Number(input.NextToken);
          if (at > 0 && o.failPage2)
            return Promise.reject(new AwsCallError("cloudformation", action, "Throttling", 400));
          // One resource a page, and a first page that is empty yet not the last.
          const rows = at === 0 ? [] : s.resources.slice(at - 1, at);
          const more = at < s.resources.length;
          return answer({
            StackResourceSummaries: rows.map((r) => ({ LogicalResourceId: r.id, ResourceStatus: r.status })),
            ...(more ? { NextToken: String(at + 1) } : {}),
          });
        }
        case "ListChangeSets": {
          if (o.failListChangeSets)
            return Promise.reject(new AwsCallError("cloudformation", action, "Throttling", 400));
          const s = find(input.StackName, region);
          return answer({
            Summaries: (s?.changeSets ?? []).map((c) => ({
              ChangeSetId: c.id,
              Status: c.status,
              ExecutionStatus: c.exec,
            })),
          });
        }
        case "DeleteStack": {
          if (o.denyDelete) return Promise.reject(new AwsCallError("cloudformation", action, "AccessDenied", 403));
          const s = byArn(input.StackName);
          if (s === undefined) return Promise.reject(notFound(action, "Stack does not exist"));
          if (!o.ignoreDelete) s.status = "DELETE_COMPLETE";
          return answer({});
        }
        case "CreateChangeSet": {
          let s = find(input.StackName, region);
          if (s === undefined) {
            n += 1;
            s = add({
              id: arnOf(region, String(input.StackName), n),
              name: String(input.StackName),
              region,
              status: "REVIEW_IN_PROGRESS",
            });
          }
          if (s.changeSets.some((c) => c.name === input.ChangeSetName))
            return Promise.reject(new AwsCallError("cloudformation", action, "AlreadyExistsException", 400));
          n += 1;
          const id = `arn:aws:cloudformation:${region}:${ACCOUNT}:changeSet/${String(input.ChangeSetName)}/${uuid(n)}`;
          const params = Object.fromEntries(
            ((input.Parameters ?? []) as { ParameterKey: string; ParameterValue: string }[]).map((p) => [
              p.ParameterKey,
              p.ParameterValue,
            ]),
          );
          if (!origins.has(s.id)) origins.set(s.id, String(input.ClientToken));
          s.changeSets.push({
            id,
            name: String(input.ChangeSetName),
            status: "CREATE_COMPLETE",
            exec: "AVAILABLE",
            params,
          });
          return answer({ Id: id, StackId: s.id });
        }
        case "DescribeChangeSet": {
          const s = stacks.find((x) => x.changeSets.some((c) => c.id === input.ChangeSetName));
          const c = s?.changeSets.find((x) => x.id === input.ChangeSetName);
          if (s === undefined || c === undefined)
            return Promise.reject(new AwsCallError("cloudformation", action, "ChangeSetNotFound", 404));
          return answer({
            ChangeSetId: c.id,
            ChangeSetName: c.name,
            StackId: s.id,
            StackName: s.name,
            Status: c.status,
            ExecutionStatus: c.exec,
            Changes: (o.rows ?? [{ id: "ReleaseBucket", type: "AWS::S3::Bucket" }]).map((r) => ({
              Type: "Resource",
              ResourceChange: { Action: "Add", LogicalResourceId: r.id, ResourceType: r.type, Scope: [], Details: [] },
            })),
          });
        }
        case "ExecuteChangeSet": {
          const s = stacks.find((x) => x.changeSets.some((c) => c.id === input.ChangeSetName));
          const c = s?.changeSets.find((x) => x.id === input.ChangeSetName);
          if (s === undefined || c === undefined)
            return Promise.reject(new AwsCallError("cloudformation", action, "ChangeSetNotFound", 404));
          s.status = "CREATE_COMPLETE";
          s.params = c.params;
          s.changeSets = [];
          return answer({});
        }
        default:
          return Promise.reject(new Error(`unexpected cloudformation:${action}`));
      }
    },
  };
  const deletes = () => calls.filter((c) => c.action === "DeleteStack").map((c) => c.input.StackName);
  const reads = {
    describeStackOperations: vi.fn((stackId: string) =>
      Promise.resolve({
        next: null,
        items: [
          {
            stackId,
            operationId: "first",
            operationType: "CREATE_CHANGESET",
            clientRequestToken: origins.get(stackId) ?? null,
            time: new Date(issuedAt),
          },
        ],
      }),
    ),
    describeStacks: vi.fn().mockImplementation((name: string) => {
      const active = stacks.find((s) => s.name === name && s.status !== "DELETE_COMPLETE");
      return Promise.resolve({ next: null, items: active ? [{ stackId: active.id, stackStatus: active.status }] : [] });
    }),
    describeChangeSet: vi.fn().mockImplementation((id: string) => {
      const active = stacks.find((s) => s.changeSets.some((c) => c.id === id));
      const c = active?.changeSets.find((c) => c.id === id);
      return Promise.resolve({
        changeSetId: id,
        changeSetName: c?.name,
        stackId: active?.id,
        stackName: active?.name,
        executionStatus: c?.exec,
      });
    }),
  };
  return { aws, calls, add, stacks, deletes, reads };
}

const quiet = () => Promise.resolve();

// --- The shared helper, read alone --------------------------------------------------------------------------------

const BASE_TARGET: StackRecoverTarget = {
  kind: "base",
  stack: "wardensec-base",
  region: "us-east-1",
  account: ACCOUNT,
  resume: "warden setup go --to v0.1.0 --plan-sha 1234abcd",
};
const OWN = arnOf("us-east-1", "wardensec-base", 1);

type Row = readonly [
  string,
  (w: ReturnType<typeof world>) => void,
  WorldOptions,
  { stackIds: readonly string[]; installId?: string; originTokens?: readonly string[] },
  RegExp,
];

const NEGATIVE: readonly Row[] = [
  [
    "a same-name stack whose ARN differs from the receipt's",
    (w) =>
      w.add({
        id: arnOf("us-east-1", "wardensec-base", 9),
        name: "wardensec-base",
        region: "us-east-1",
        status: "REVIEW_IN_PROGRESS",
      }),
    {},
    { stackIds: [OWN] },
    /no receipt of this install records that exact stack ARN/,
  ],
  [
    "a stack found by name alone, with no receipt at all",
    (w) => w.add({ id: OWN, name: "wardensec-base", region: "us-east-1", status: "REVIEW_IN_PROGRESS" }),
    {},
    { stackIds: [] },
    /no receipt of this install records that exact stack ARN/,
  ],
  [
    "a stack that still holds one resource",
    (w) =>
      w.add({
        id: OWN,
        name: "wardensec-base",
        region: "us-east-1",
        status: "ROLLBACK_COMPLETE",
        resources: [
          { id: "Gone", status: "DELETE_COMPLETE" },
          { id: "LogBucket", status: "DELETE_FAILED" },
        ],
      }),
    {},
    { stackIds: [OWN] },
    /still holds 1 resource \(LogBucket first\)/,
  ],
  [
    "a resource list whose second page fails",
    (w) =>
      w.add({
        id: OWN,
        name: "wardensec-base",
        region: "us-east-1",
        status: "ROLLBACK_COMPLETE",
        resources: [{ id: "Gone", status: "DELETE_COMPLETE" }],
      }),
    { failPage2: true },
    { stackIds: [OWN] },
    /resource list could not be read in full \(Throttling\)/,
  ],
  [
    "a create still running",
    (w) => w.add({ id: OWN, name: "wardensec-base", region: "us-east-1", status: "CREATE_IN_PROGRESS" }),
    {},
    { stackIds: [OWN] },
    /CloudFormation is working on it now \(CREATE_IN_PROGRESS\)/,
  ],
  [
    "a review shell whose change set is executing",
    (w) =>
      w.add({
        id: OWN,
        name: "wardensec-base",
        region: "us-east-1",
        status: "REVIEW_IN_PROGRESS",
        changeSets: [{ id: "cs", name: "x", status: "CREATE_COMPLETE", exec: "EXECUTE_IN_PROGRESS", params: {} }],
      }),
    {},
    { stackIds: [OWN] },
    /CloudFormation is working on its change set cs/,
  ],
  [
    "a review shell whose change sets cannot all be read",
    (w) => w.add({ id: OWN, name: "wardensec-base", region: "us-east-1", status: "REVIEW_IN_PROGRESS" }),
    { failListChangeSets: true },
    { stackIds: [OWN] },
    /its change sets could not all be read/,
  ],
  [
    "a stack whose description cannot be read",
    (w) => w.add({ id: OWN, name: "wardensec-base", region: "us-east-1", status: "REVIEW_IN_PROGRESS" }),
    { failDescribe: true },
    { stackIds: [OWN] },
    /its description could not be read \(Throttling\)/,
  ],
  [
    "a stack that names a service role this install did not give it",
    (w) => w.add({ id: OWN, name: "wardensec-base", region: "us-east-1", status: "ROLLBACK_COMPLETE", role: DEPLOY }),
    {},
    { stackIds: [OWN] },
    /names a service role this install did not give it/,
  ],
  [
    "a settled stack",
    (w) => w.add({ id: OWN, name: "wardensec-base", region: "us-east-1", status: "CREATE_COMPLETE" }),
    {},
    { stackIds: [OWN] },
    /it is CREATE_COMPLETE, not an empty or failed stack/,
  ],
  [
    "this install's tag with another request's first change set",
    (w) =>
      w.add({
        id: OWN,
        name: "wardensec-base",
        region: "us-east-1",
        status: "ROLLBACK_COMPLETE",
        tags: { "wardensec:install": "abcd2345" },
      }),
    {},
    { stackIds: [], installId: "abcd2345", originTokens: ["mine"] },
    /no receipt of this install records that exact stack ARN/,
  ],
];

describe("the trust guard on a leftover stack", () => {
  it.each(NEGATIVE)(
    "holds %s in Warden's own words and never deletes it",
    async (_name, seed, options, receipt, why) => {
      const w = world("us-east-1", options);
      seed(w);
      const out = await recoverOwnedEmptyOrFailedStack(
        { aws: w.aws, sleep: quiet, firstToken: async () => "another" },
        BASE_TARGET,
        receipt,
      );
      expect(out.state).toBe("held");
      if (out.state !== "held") return;
      expect(w.deletes()).toEqual([]);
      expect(out.lines[0]).toMatch(why);
      expect(out.lines[0]).toContain("deleted nothing");
      expect(out.lines[0]).toContain("This is Warden's own ownership check, not an error from AWS.");
      const text = out.lines.join("\n");
      expect(text).not.toMatch(/AWS reported|warden uninstall|\.\./);
      expect(out.lines.slice(-2)).toEqual(["Then resume the approved plan:", BASE_TARGET.resume]);
      // The scoped step names the one stack by its ARN whenever it was read.
      if (out.stackId !== null)
        expect(out.lines).toContain(`aws cloudformation delete-stack --stack-name ${out.stackId} --region us-east-1`);
    },
  );

  it("proves ownership by this install's tag and its own first change-set token when no receipt names the ARN", async () => {
    const w = world("us-east-1");
    w.add({
      id: OWN,
      name: "wardensec-base",
      region: "us-east-1",
      status: "ROLLBACK_COMPLETE",
      tags: { "wardensec:install": "abcd2345" },
    });
    const firstToken = vi.fn(async () => "mine");
    const proof = { stackIds: [], installId: "abcd2345", originTokens: ["mine"] };
    expect(await verifyStackOwnershipForRecovery({ aws: w.aws, firstToken }, BASE_TARGET, proof)).toEqual({
      state: "owned",
      stackId: OWN,
      status: "ROLLBACK_COMPLETE",
    });
    expect(firstToken).toHaveBeenCalledWith(OWN);
  });

  it("reads every page of resources before it calls a stack empty", async () => {
    const w = world("us-east-1");
    w.add({
      id: OWN,
      name: "wardensec-base",
      region: "us-east-1",
      status: "ROLLBACK_COMPLETE",
      resources: [
        { id: "A", status: "DELETE_COMPLETE" },
        { id: "B", status: "DELETE_COMPLETE" },
      ],
    });
    const out = await recoverOwnedEmptyOrFailedStack({ aws: w.aws, sleep: quiet }, BASE_TARGET, {
      stackIds: [OWN],
    });
    expect(out.state).toBe("deleted");
    expect(w.calls.filter((c) => c.action === "ListStackResources").map((c) => c.input.NextToken)).toEqual([
      undefined,
      "1",
      "2",
    ]);
  });

  it("deletes the one proven stack by its ARN and its own token, then reads it back gone", async () => {
    const w = world("us-east-1");
    w.add({ id: OWN, name: "wardensec-base", region: "us-east-1", status: "REVIEW_IN_PROGRESS" });
    const recordIntent = vi.fn(() => true);
    const out = await recoverOwnedEmptyOrFailedStack({ aws: w.aws, sleep: quiet, recordIntent }, BASE_TARGET, {
      stackIds: [OWN],
    });
    expect(out).toEqual({
      state: "deleted",
      stackId: OWN,
      lines: [
        `wardensec-base (${OWN}) was this install's own empty administrator base stack; Warden deleted that stack alone and CloudFormation no longer lists it.`,
      ],
    });
    const request = { StackName: OWN, ClientRequestToken: recoverToken("base", OWN) };
    expect(w.calls.filter((c) => c.action === "DeleteStack").map((c) => c.input)).toEqual([request]);
    expect(recordIntent).toHaveBeenCalledWith({ operation: "DeleteStack", request });
    // Read back by its ARN after the delete.
    const after = w.calls.findIndex((c) => c.action === "DeleteStack");
    expect(w.calls.slice(after + 1).some((c) => c.action === "DescribeStacks" && c.input.StackName === OWN)).toBe(true);
  });

  it("keeps an unread exact ARN unverified after deletion", async () => {
    const w = world("us-east-1", { invalidDeleteRead: true });
    w.add({ id: OWN, name: "wardensec-base", region: "us-east-1", status: "REVIEW_IN_PROGRESS" });
    const out = await recoverOwnedEmptyOrFailedStack({ aws: w.aws, sleep: quiet }, BASE_TARGET, { stackIds: [OWN] });
    expect(out.state).toBe("unverified");
    expect(w.deletes()).toEqual([OWN]);
  });

  it("never says deleted while CloudFormation still lists the stack", async () => {
    const w = world("us-east-1", { ignoreDelete: true });
    w.add({ id: OWN, name: "wardensec-base", region: "us-east-1", status: "REVIEW_IN_PROGRESS" });
    const out = await recoverOwnedEmptyOrFailedStack({ aws: w.aws, sleep: quiet }, BASE_TARGET, {
      stackIds: [OWN],
    });
    expect(out.state).toBe("unverified");
    if (out.state !== "unverified") return;
    expect(out.lines[0]).toContain("is still standing");
    expect(out.lines.join("\n")).not.toMatch(/deleted that stack|no longer lists it\./);
  });

  it("says AWS's refusal of the delete is AWS's, with the scoped step", async () => {
    const w = world("us-east-1", { denyDelete: true });
    w.add({ id: OWN, name: "wardensec-base", region: "us-east-1", status: "REVIEW_IN_PROGRESS" });
    const out = await recoverOwnedEmptyOrFailedStack({ aws: w.aws, sleep: quiet }, BASE_TARGET, {
      stackIds: [OWN],
    });
    expect(out.state).toBe("held");
    if (out.state !== "held") return;
    expect(out.lines[0]).toMatch(/^AWS refused the delete of wardensec-base .*\(AccessDenied\)/);
    expect(out.lines.join("\n")).toContain(`aws cloudformation delete-stack --stack-name ${OWN} --region us-east-1`);
  });
});

// --- The three kinds of stack, each through its own entry --------------------------------------------------------

const BASE_TEMPLATE = new TextEncoder().encode(
  "AWSTemplateFormatVersion: '2010-09-09'\nResources:\n  ReleaseBucket:\n    Type: AWS::S3::Bucket\n",
);
const release = verifiedWith({ "wardensec-base.yaml": { bytes: BASE_TEMPLATE, delivery: ["inline"] } });

/** An earlier run's CREATE receipt: for that exact shell, or (`owned` false) for another stack of the same name. */
const receiptArn = (old: string, owned: boolean) => (owned ? old : old.replace(/[0-9]+$/, "999"));

async function baseRun(status: string, owned = true) {
  const w = world("us-east-1");
  const old = arnOf("us-east-1", "wardensec-base", 1);
  const receipts = memoryChangeSetReceipts();
  receipts.record({
    stack: "wardensec-base",
    name: "wd-bootstrap-old",
    token: "earlier",
    changeSetId: "cs",
    stackId: receiptArn(old, owned),
  });
  w.add({ id: old, name: "wardensec-base", region: "us-east-1", status });
  const out = await bootstrapStack(
    {
      aws: w.aws,
      window: new WindowWorld().port(),
      region: "us-east-1",
      confirm: vi.fn(async () => true),
      sleep: quiet,
      receipts,
      resume: "warden setup go --plan-sha 1234abcd",
    },
    { stack: "wardensec-base", release, template: BASE_TEMPLATE, parameters: { InstallId: "abcd2345" } },
  );
  return {
    w,
    old,
    done: out.state === "executed",
    lines: out.state === "refused" ? [out.detail, ...(out.next ?? [])] : [],
  };
}

const issuedAt = 1_900_000_000_000;
const windowMs = setupSessionWindow(15) * 1000;
const deployScope = (stack: string, region: string, home: string): BootstrapDeploymentScope => ({
  account: ACCOUNT,
  homeRegion: home,
  region,
  installId: "abcd2345",
  hosting: "eks",
  stack,
  name: "wardensec-a06-1-0123456789ab",
  templateSha256: "a".repeat(64),
  templateVersion: "version",
  windowSeconds: windowMs / 1000,
  session: { issuedAt, deadline: issuedAt + windowMs },
});
const urlOf = (s: BootstrapDeploymentScope) =>
  deploymentTemplateLocation({
    account: s.account,
    installId: s.installId,
    stack: s.stack,
    sha256: s.templateSha256,
    version: s.templateVersion,
    storeRegion: s.homeRegion,
  }).url;

async function hubRun(status: string, owned = true) {
  const w = world("eu-west-1");
  const old = arnOf("eu-west-1", "wardensec-hub", 1);
  w.add({
    id: old,
    name: "wardensec-hub",
    region: "eu-west-1",
    status,
    ...(status === "ROLLBACK_COMPLETE" ? { role: DEPLOY } : {}),
  });
  const receipts = memoryChangeSetReceipts();
  receipts.record({
    stack: "wardensec-hub",
    name: "wardensec-a06-1-0123456789ab",
    token: "earlier",
    changeSetId: "cs",
    stackId: receiptArn(old, owned),
  });
  const scope = {
    ...deployScope("wardensec-hub", "eu-west-1", "eu-west-1"),
    plannedStackId: old,
    proposalJournal: receipts,
  };
  const ops = bootstrapStackOps(
    { aws: w.aws, window: new WindowWorld().port() },
    scope,
    async () => "pre_genesis",
    () => issuedAt + 1,
    w.reads,
    w.aws,
  );
  try {
    const made = await ops.createChangeSet(
      {
        StackName: "wardensec-hub",
        ChangeSetName: scope.name,
        ChangeSetType: "CREATE",
        ClientToken: "this-run",
        TemplateURL: urlOf(scope),
        Parameters: [{ ParameterKey: "AuthorityGeneration", ParameterValue: "01" }],
      },
      "eu-west-1",
    );
    await ops.executeChangeSet({
      changeSetId: made.id ?? "",
      stackId: made.stackId ?? "",
      region: "eu-west-1",
      clientToken: "this-run",
    });
    const fresh = w.stacks.find((s) => s.name === "wardensec-hub" && s.id !== old);
    return { w, old, done: fresh?.status === "CREATE_COMPLETE", lines: [] as string[] };
  } catch (e) {
    const lines = e instanceof AwsCallError ? (e.detail ?? "").split("\n") : [String(e)];
    return {
      w,
      old,
      done: false,
      lines: failedInitialStackLines(
        "wardensec-hub",
        `cloudformation:CreateChangeSet failed with ${e instanceof AwsCallError ? e.code : "?"}\n${lines.join("\n")}`,
        "warden setup go --plan-sha 1234abcd",
      ),
    };
  }
}

const REGION = "eu-west-1";
const HOME = "us-east-1";
async function regionRun(status: string, owned = true) {
  const stack = memberAuditName(REGION) as string;
  const w = world(HOME, { rows: Object.keys(WATCH_RULES).map((id) => ({ id, type: "AWS::Events::Rule" })) });
  const old = arnOf(REGION, stack, 1);
  // A review shell reads back with no tag and no role; a rolled-back create with both.
  w.add({
    id: old,
    name: stack,
    region: REGION,
    status,
    ...(status === "REVIEW_IN_PROGRESS" ? {} : { role: DEPLOY, tags: { "wardensec:install": "abcd2345" } }),
  });
  const receipts = memoryChangeSetReceipts();
  receipts.record({
    stack,
    name: "wardensec-a06-1-0123456789ab",
    token: "earlier",
    changeSetId: "cs",
    stackId: receiptArn(old, owned),
  });
  const scope = deployScope(stack, REGION, HOME);
  const intent = regionalAuditIntent({
    enabled: [HOME, REGION],
    optedOut: [],
    home: HOME,
    account: ACCOUNT,
    partition: "aws",
    templateSha256: "b".repeat(64),
  });
  const parameters = { InstallId: "abcd2345", RegionalAuditOnly: "yes" };
  const outcomes = await reconcileApprovedRegionalAudit({
    aws: w.aws,
    account: ACCOUNT,
    installId: "abcd2345",
    intent,
    parameters,
    expectedCanon: undefined,
    templateUrl: async () => urlOf(scope),
    issueOps: async (region, name, changeSet) =>
      bootstrapStackOps(
        { aws: w.aws, window: new WindowWorld().port() },
        { ...scope, stack: name, region, name: changeSet, proposalJournal: receipts },
        async () => "pre_genesis",
        () => issuedAt + 1,
        w.reads,
        // The administrator's own door in the stack's Region, as the approved source issues it.
        inRegion(w.aws, region),
      ),
    sleep: quiet,
    now: () => issuedAt + 1,
    deadline: issuedAt + windowMs,
  });
  const outcome = outcomes.find((x) => x.region === REGION);
  return {
    w,
    old,
    done: outcome?.state === "completed",
    lines: formatRegionalAuditLines(outcomes, "warden setup go --plan-sha 1234abcd"),
  };
}

const CLASSES = [
  ["wardensec-base at A02", baseRun, ["REVIEW_IN_PROGRESS"]],
  ["wardensec-hub at A06", hubRun, ["REVIEW_IN_PROGRESS", "ROLLBACK_COMPLETE"]],
  [`${memberAuditName(REGION)}`, regionRun, ["REVIEW_IN_PROGRESS", "ROLLBACK_COMPLETE"]],
] as const;

describe("this install's own empty or failed stack, across the three kinds of stack", () => {
  it.each(CLASSES.flatMap(([name, run, states]) => states.map((status) => [name, status, run] as const)))(
    "%s in %s: verified, deleted alone with readback, and the run goes on",
    async (_name, status, run) => {
      const { w, old, done, lines } = await run(status);
      expect(w.deletes()).toEqual([old]);
      expect(w.stacks.find((s) => s.id === old)?.status).toBe("DELETE_COMPLETE");
      expect(done).toBe(true);
      expect(lines.join("\n")).not.toMatch(/warden uninstall|BOOTSTRAP_CHANGE_SET_FAILED|AWS reported/);
    },
  );

  it.each(CLASSES.map(([name, run]) => [name, run] as const))(
    "%s: a shell no receipt of this install names holds, naming the stack, its scoped step and the resume line",
    async (_name, run) => {
      const { w, old, done, lines } = await run("REVIEW_IN_PROGRESS", false);
      expect(w.deletes()).toEqual([]);
      expect(done).toBe(false);
      const text = lines.join("\n");
      expect(text).toContain(`(${old})`);
      expect(text).toContain("This is Warden's own ownership check, not an error from AWS.");
      expect(text).toContain(`aws cloudformation delete-stack --stack-name ${old}`);
      expect(text).toContain("warden setup go --plan-sha 1234abcd");
      expect(text).not.toMatch(/warden uninstall|AWS reported|\.\./);
    },
  );
});

// --- A declined preview: its shell is gone before anything says so ------------------------------

async function declined(options: WorldOptions) {
  const w = world("us-east-1", options);
  const receipts = memoryChangeSetReceipts();
  const out = await bootstrapStack(
    {
      aws: w.aws,
      window: new WindowWorld().port(),
      region: "us-east-1",
      confirm: vi.fn(async () => false),
      sleep: quiet,
      receipts,
    },
    { stack: "wardensec-base", release, template: BASE_TEMPLATE, parameters: { InstallId: "abcd2345" } },
  );
  const made = w.stacks.find((s) => s.name === "wardensec-base");
  return { w, receipts, out, made };
}

describe("a declined A02 preview", () => {
  it("deletes the shell it made and says deleted only once CloudFormation no longer lists it", async () => {
    const { w, receipts, out, made } = await declined({});
    expect(out.state).toBe("not_executed");
    expect(w.deletes()).toEqual([made?.id]);
    expect(made?.status).toBe("DELETE_COMPLETE");
    if (out.state !== "not_executed") return;
    expect(out.cleanup?.[0]).toContain("Warden deleted that stack alone and CloudFormation no longer lists it.");
    // whoami lists nothing still standing once it reads the stack back gone.
    expect(await standingShellLines(w.aws, receipts.all)).toEqual([]);
    expect(receipts.all.map((r) => r.declined)).toEqual([true]);
  });

  it("says the shell is still standing, never deleted, while the delete lags, and so does whoami", async () => {
    const { w, receipts, out, made } = await declined({ ignoreDelete: true });
    expect(out.state).toBe("not_executed");
    if (out.state !== "not_executed") return;
    const said = (out.cleanup ?? []).join("\n");
    expect(said).toContain(
      `wardensec-base (${made?.id}) is this install's own empty administrator base stack and is still standing`,
    );
    expect(said).not.toMatch(/deleted that stack|no longer lists it\./);
    const whoami = await standingShellLines(w.aws, receipts.all);
    expect(whoami).toEqual([
      `Still standing: wardensec-base (${made?.id}) is REVIEW_IN_PROGRESS, made by setup on this machine for a step you declined. The next run of the approved plan deletes it once it proves it holds nothing.`,
    ]);
    // Gone at last: whoami stops listing it.
    if (made) made.status = "DELETE_COMPLETE";
    expect(await standingShellLines(w.aws, receipts.all)).toEqual([]);
  });

  it("never calls a stack gone that whoami could not read", async () => {
    const receipts = memoryChangeSetReceipts();
    receipts.record({
      stack: "wardensec-base",
      name: "n",
      token: "t",
      changeSetId: "cs",
      stackId: OWN,
      declined: true,
    });
    const denied: AwsCaller = {
      call: () => Promise.reject(new AwsCallError("cloudformation", "DescribeStacks", "AccessDenied", 403)),
    };
    expect(await standingShellLines(denied, receipts.all)).toEqual([
      `Not read: wardensec-base (${OWN}) could not be read (AccessDenied); Warden does not say it is gone.`,
    ]);
    const invalid: AwsCaller = {
      call: () =>
        Promise.reject(
          new AwsCallError("cloudformation", "DescribeStacks", "ValidationError", 400, "Invalid stack name"),
        ),
    };
    expect(await standingShellLines(invalid, receipts.all)).toEqual([
      `Not read: wardensec-base (${OWN}) could not be read (ValidationError); Warden does not say it is gone.`,
    ]);
    expect(await standingShellLines(denied, null)).toEqual([
      "The receipts of the stacks setup made on this machine could not be read, so Warden does not say they are gone.",
    ]);
  });
});

// --- Whose refusal it was --------------------------------------------------------------------------------------------

describe("a stopped first creation's words", () => {
  it("never calls Warden's own refusal AWS's, never ends in '..', and never sends one stack to the whole uninstall", () => {
    const error = new AwsCallError(
      "cloudformation",
      "CreateChangeSet",
      "BOOTSTRAP_CREATE_ORIGIN_CHANGED",
      null,
      "The approved bootstrap deployment is closed.",
    );
    const lines = failedInitialStackLines(
      "wardensec-hub",
      `${error.service}:${error.action} failed with ${error.code}.`,
      "warden setup go --plan-sha 1234abcd",
    );
    expect(lines[0]).toBe(
      "wardensec-hub stopped on Warden's own check (BOOTSTRAP_CREATE_ORIGIN_CHANGED), not on an error from AWS: cloudformation:CreateChangeSet failed with BOOTSTRAP_CREATE_ORIGIN_CHANGED.",
    );
    for (const line of lines) {
      expect(line).not.toMatch(/\.\.$/);
      expect(line).not.toContain("AWS reported");
      expect(line).not.toContain("warden uninstall");
    }
    expect(lines.at(-1)).toBe("Then resume the approved plan: warden setup go --plan-sha 1234abcd");
  });

  it("keeps AWS's own reason as AWS's", () => {
    expect(failedInitialStackLines("wardensec-hub", "the SNS topic quota was exceeded.")[0]).toBe(
      "wardensec-hub failed. AWS reported the SNS topic quota was exceeded.",
    );
  });

  it("prints a Region's hold under the grouped line", () => {
    const lines = formatRegionalAuditLines(
      [
        {
          region: REGION,
          state: "failed",
          cause: "BOOTSTRAP_STACK_HELD",
          lines: ["Warden held x.", "Check only that stack: y"],
        },
      ],
      "warden setup go --plan-sha 1234abcd",
    );
    expect(lines).toEqual([
      "Regional forwarding: 0 of 1 Regions covered, 1 failed, 0 not started.",
      "  BOOTSTRAP_STACK_HELD: 1.",
      `Failed Regions: ${REGION}.`,
      "Warden held x.",
      "Check only that stack: y",
      "Next:",
      "  warden setup go --plan-sha 1234abcd",
    ]);
  });
});

// --- Every path, from the source -------------------------------------------------------------------------------------

const SETUP = join(import.meta.dirname, "..");
const sources = (dir: string): string[] =>
  readdirSync(dir, { withFileTypes: true }).flatMap((e) =>
    e.isDirectory()
      ? e.name === "__fixtures__"
        ? []
        : sources(join(dir, e.name))
      : e.name.endsWith(".ts") && !e.name.endsWith(".test.ts")
        ? [join(dir, e.name)]
        : [],
  );
// Removal is its own protocol, with the person's own approval and its own guard (tools/cfn-sender-inventory.test.ts).
const REMOVAL = /^(?:uninstall\/|uninstall-[a-z-]+\.ts$|network\/administrator\.ts$)/;
// The deploy-role delete of this release's own failed release store or gate: inside a deploy window, once the person
// types yes (src/setup/bootstrap/index.ts deleteOwnFailed).
const PERSON_CONFIRMED = "bootstrap/index.ts:deleteOwnFailed";

function deleteSites(): { site: string; text: string }[] {
  const out: { site: string; text: string }[] = [];
  for (const file of sources(SETUP)) {
    const rel = relative(SETUP, file);
    if (REMOVAL.test(rel)) continue;
    const text = readFileSync(file, "utf8");
    // A send: the door's call of the verb, or a client's deleteStack.
    // (The shared recovery's own call of its door is read on its own below.)
    for (const m of text.matchAll(/\.call\(\s*"cloudformation",\s*"DeleteStack"|(?<!\.door)\.deleteStack\(/g)) {
      const before = text.slice(0, m.index);
      const fn = [...before.matchAll(/(?:async\s+)?function\s+([A-Za-z0-9_]+)\s*\(/g)].at(-1);
      out.push({
        site: `${rel}:${fn?.[1] ?? "<module>"}`,
        text: text.slice(fn?.index ?? 0, (m.index ?? 0) + m[0].length),
      });
    }
  }
  return out;
}

describe("the install path's stack deletes, read from the source", () => {
  it("deletes a leftover stack only through the shared recovery, after its ownership proof, by the stack's ARN", () => {
    const sites = deleteSites();
    // Every DeleteStack the install path can send: the shared recovery's one guarded delete, and the person-confirmed
    // delete of this release's failed deploy-role stack. A new one anywhere under src/setup fails here.
    expect([...new Set(sites.map((s) => s.site))].sort()).toEqual(
      ["bootstrap/index.ts:deleteOwnShell", PERSON_CONFIRMED].sort(),
    );
    // That delete is called from one place, the shared recovery, after its proof, with the ARN it proved.
    const callers = sources(SETUP).flatMap((file) => {
      const text = readFileSync(file, "utf8");
      return [...text.matchAll(/(?<!function )\bdeleteOwnShell\(/g)].map((m) => ({
        file: relative(SETUP, file),
        at: m.index ?? 0,
        text,
      }));
    });
    expect(callers.map((c) => c.file)).toEqual(["bootstrap/stack-recover.ts"]);
    const [only] = callers;
    const body =
      only?.text.slice(only.text.indexOf("export async function recoverOwnedEmptyOrFailedStack"), only.at) ?? "";
    expect(body).toMatch(/const owned = await verifyStackOwnershipForRecovery\(/);
    expect(body).toMatch(/if \(owned\.state === "hold"\)/);
    expect(body).toMatch(/const request = \{ StackName: stackId, ClientRequestToken: recoverToken\(/);
  });

  it("runs the shared recovery on every CREATE of the three kinds of stack", () => {
    const read = (path: string) => readFileSync(join(SETUP, path), "utf8");
    // A02: the base's own review shell, a stale change-set name, a failed change set, a declined preview, and a create
    // that rolled back.
    const a02 = read("bootstrap/index.ts");
    expect([...a02.matchAll(/await recoverA02Shell\(/g)]).toHaveLength(5);
    expect(a02).toMatch(/return recoverOwnedEmptyOrFailedStack\(/);
    // The hub and every Region's forwarding stack: every CREATE the approved deployment session makes.
    const deployment = read("bootstrap/deployment.ts");
    expect(deployment).toMatch(
      /if \(!update && shells !== undefined\) \{[\s\S]*?await recoverOwnedEmptyOrFailedStack\(/,
    );
    // The Regions hand an empty or failed stack to that CREATE instead of refusing it on its missing tag.
    const regions = read("regional-audit-run.ts");
    expect(regions).toMatch(/RECOVERABLE_SHELLS\.has\(current\?\.StackStatus/);
    // The approved source carries the administrator's own door for that recovery.
    expect(read("main.ts")).toMatch(/recoverShells: \(at\) => bootstrapAws\(\{ region: at, credentials: snapshot \}\)/);
  });
});
