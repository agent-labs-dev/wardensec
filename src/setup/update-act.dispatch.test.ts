import { createHash } from "node:crypto";
import { writeFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { buildCatalogue } from "../../tools/acts/index.js";
import { STACK_NAMES } from "../install/contract.js";
import { makeTempDir } from "../testing/__fixtures__/temp.js";
import { clientShaped } from "./__fixtures__/client-shaped.js";
import { confirmedSetupRoute, SdkError, sdkLoader } from "./__fixtures__/sdk.js";
import { recordingAws, verifiedWith } from "./__fixtures__/verified.js";
import { catalogueSha256 } from "./catalogue.js";
import { type SetupDeps, setupDispatch } from "./dispatch.js";
import { stockObjects } from "./stock.js";

// A hub on an earlier release, through the real dispatcher: a stack act on a stack that already exists is an update of it. `setup show --act A06`
// on an estate whose hub is live on an earlier release prints MODIFIES with the change list the install service plans
// for it (Add, Modify, Remove; replaced or not) and the parameters that change, the plan hash covers that list, and the
// gate holds CloudFormation's change list to it. A hub that does not exist keeps the first-install card.

const enc = (s: string) => new TextEncoder().encode(s);
const sha = (b: Uint8Array) => createHash("sha256").update(b).digest("hex");
const b64 = (b: Uint8Array) => createHash("sha256").update(b).digest("base64");

const REGION = "eu-central-1";
const ACCOUNT = "123456789012";
const INSTALL = "zdwjx3gv";
const BUCKET = `wardensec-release-${ACCOUNT}-${INSTALL}`;
const RELEASE = "v0.4.1";

const ANSWERS = {
  v: 2,
  region: REGION,
  zone: "wardensec.example.com",
  cluster: "demo-cluster",
  whereDnsLives: "elsewhere",
  firstOperatorEmail: "you@example.com",
  stateRetentionDays: "30",
  watchScope: "this-account",
};

type FileAct = {
  id: string;
  kind: string;
  needs: string[];
  stack?: {
    templateFile: string;
    templateSha256: string;
    parameters: unknown[];
    nameKey: string;
    defaults?: Record<string, string>;
    fixed?: Record<string, string>;
  };
  disclosure: { changes: { logicalId: string; type: string; action: string }[] };
};

const PICKED = ["A06"];
const PICKED_ACTS = (buildCatalogue({ release: RELEASE }).acts as unknown as FileAct[]).filter((a) =>
  PICKED.includes(a.id),
);
const TEMPLATES: Record<string, Uint8Array> = Object.fromEntries(
  PICKED_ACTS.map((a) => a.stack?.templateFile ?? "").map((file) => [
    file,
    enc(`AWSTemplateFormatVersion: '2010-09-09'\nDescription: ${file}\nResources: {}\n`),
  ]),
);
// Every parameter but the install's id is cleared: what is under test is where that one value comes from.
const ACTS = PICKED_ACTS.map((a) => {
  // The template defaults the act states are parameters too, and are cleared with them.
  const { defaults: _cleared, fixed: _decided, ...stack } = a.stack as NonNullable<FileAct["stack"]>;
  return {
    ...a,
    needs: [],
    stack: {
      ...stack,
      parameters: [
        { name: "InstallId", from: "installId" },
        { name: "Release", from: "release" },
      ],
      templateSha256: sha(TEMPLATES[stack.templateFile] as Uint8Array),
    },
  };
});

const VERIFIED = (() => {
  const base = verifiedWith(
    Object.fromEntries(Object.entries(TEMPLATES).map(([n, bytes]) => [n, { bytes, delivery: ["bucket" as const] }])),
  );
  const release_text = enc(`wardensec-release 15\nrelease ${RELEASE}\nend\n`);
  return {
    release_text,
    verified: {
      ...base,
      text: { ...base.text, release: RELEASE },
      release_sha256: sha(release_text),
      // Every file but the two templates is an image layout, which A03 leaves to the registry.
      manifest: {
        ...base.manifest,
        files: Object.fromEntries(
          Object.entries(base.manifest.files).map(([n, f]) => [
            n,
            TEMPLATES[n] !== undefined ? f : { ...f, delivery: ["registry" as const] },
          ]),
        ),
      },
    },
  };
})();

type Obj = { bytes: Uint8Array; version: string };

async function stockedBucket(): Promise<Map<string, Obj>> {
  const objects = new Map<string, Obj>();
  const aws = recordingAws({
    "s3:PutObject": (input) => {
      const key = String(input.Key);
      const version = `v${objects.size + 1}`;
      objects.set(key, { bytes: input.Body as Uint8Array, version });
      return { VersionId: version };
    },
  });
  const out = await stockObjects(
    { aws, account: ACCOUNT, bucket: BUCKET, read: (n) => TEMPLATES[n] ?? null },
    {
      release: VERIFIED.verified,
      releaseText: VERIFIED.release_text,
      releaseJson: enc('{"v":2}'),
      sigs: [],
      roots: [],
      indexes: [],
    },
  );
  expect(out.ok, JSON.stringify(out)).toBe(true);
  return objects;
}

const HUB = STACK_NAMES.hub;
const ACT_ID = "A06";

interface Row {
  action: "Add" | "Modify" | "Remove";
  id: string;
  type: string;
  replacement?: "True" | "False" | "Conditional";
}
/** What CloudFormation reports for the hub on the previous template (every resource the new template changes is a Modify). */
const UPDATE_ROWS: Row[] = [
  { action: "Modify", id: "StateBucket", type: "AWS::S3::Bucket" },
  { action: "Modify", id: "FetchFunction", type: "AWS::Lambda::Function" },
  { action: "Modify", id: "FetchVersion", type: "AWS::Lambda::Version", replacement: "True" },
  { action: "Add", id: "DescriptionsTable", type: "AWS::DynamoDB::Table" },
  { action: "Remove", id: "FeedBucket", type: "AWS::S3::Bucket" },
];

/** The estate A02 leaves, and a hub that is `live` on an earlier release (or absent). */
function harness(
  objects: Map<string, Obj>,
  o: { hub?: { status?: string; release: string } | null; rows?: () => Row[]; refusePlan?: true } = {},
) {
  const dir = makeTempDir("warden-update-act-");
  writeFileSync(join(dir, "answers.json"), JSON.stringify(ANSWERS), "utf8");
  const body = { v: 1 as const, release: RELEASE, acts: ACTS };
  const acts = join(dir, "acts.json");
  writeFileSync(acts, JSON.stringify({ ...body, sha256: catalogueSha256(body as never) }), "utf8");
  const stacks = new Map<string, { status: string; release: string }>([
    ["wardensec-base", { status: "CREATE_COMPLETE", release: "v0.4.0" }],
    ["wardensec-base-deploy", { status: "CREATE_COMPLETE", release: "v0.4.0" }],
    ["wardensec-release", { status: "CREATE_COMPLETE", release: "v0.4.0" }],
    ["wardensec-gate", { status: "CREATE_COMPLETE", release: "v0.4.0" }],
  ]);
  const hub = o.hub === undefined ? { release: "v0.4.0" } : o.hub;
  if (hub !== null) stacks.set(HUB, { status: hub.status ?? "CREATE_COMPLETE", release: hub.release });
  const sdk = sdkLoader({
    "sns:ListSubscriptionsByTopic": confirmedSetupRoute(ANSWERS.firstOperatorEmail),
    "cloudformation:DescribeStacks": (input) => {
      const name = String(input.StackName);
      const s = stacks.get(name);
      if (s === undefined) throw new SdkError("ValidationError", 400);
      return {
        Stacks: [
          {
            StackId: `arn:aws:cloudformation:${REGION}:${ACCOUNT}:stack/${name}/1111`,
            StackName: name,
            StackStatus: s.status,
            CreationTime: new Date("2026-10-31T17:00:00.000Z"),
            Parameters: [
              { ParameterKey: "InstallId", ParameterValue: INSTALL },
              { ParameterKey: "Release", ParameterValue: s.release },
            ],
            Outputs: name === STACK_NAMES.base ? [{ OutputKey: "ReleaseBucketName", OutputValue: BUCKET }] : [],
          },
        ],
      };
    },
    "cloudformation:GetTemplateSummary": () => ({
      Parameters: [{ ParameterKey: "InstallId" }, { ParameterKey: "Release" }],
      Capabilities: ["CAPABILITY_NAMED_IAM"],
    }),
    // A real hub has 208 resources and DescribeStackResources answers the first hundred of a stack: what the stack
    // carries is never read from there whole.
    "cloudformation:DescribeStackResources": (input) => {
      if (input.LogicalResourceId === undefined) return { StackResources: [{ LogicalResourceId: "AnEarlyOne" }] };
      throw new SdkError("ValidationError", 400);
    },
    "cloudformation:DescribeStackEvents": () => ({ StackEvents: [] }),
    "s3:GetObject": (input) => {
      const x = input.Bucket === BUCKET ? objects.get(String(input.Key)) : undefined;
      if (x === undefined) throw new SdkError("NoSuchKey", 404);
      return { Body: { transformToByteArray: () => Promise.resolve(x.bytes) }, VersionId: x.version };
    },
    "s3:HeadObject": (input) => {
      const x = input.Bucket === BUCKET ? objects.get(String(input.Key)) : undefined;
      if (x === undefined) throw new SdkError("NotFound", 404);
      return { VersionId: x.version, ChecksumSHA256: b64(x.bytes), ServerSideEncryption: "AES256" };
    },
  });
  const rows = o.rows ?? (() => (hub === null ? CREATE_ROWS : UPDATE_ROWS));
  const sent: { op: string; preview?: true; params?: Record<string, string> }[] = [];
  // The change sets the fake install service's CloudFormation holds on the stack: one is made by each plan, deleted by
  // a preview once read and by a discard, and marked executed by an apply.
  const changeSets = new Map<string, { executed: boolean }>();
  const planArns = new Map<string, string>();
  let made = 0;
  const gate = clientShaped({
    executor: "gate" as const,
    send(request: unknown) {
      const r = request as {
        op: string;
        stack: string;
        preview?: true;
        plan_sha256?: string;
        keeper_params?: Record<string, string>;
      };
      sent.push({
        op: r.op,
        ...(r.preview === undefined ? {} : { preview: r.preview }),
        ...(r.keeper_params === undefined ? {} : { params: r.keeper_params }),
      });
      if (r.op === "discard") {
        const arn = planArns.get(String(r.plan_sha256)) ?? "";
        const held = changeSets.get(arn);
        const deleted = held !== undefined && !held.executed;
        if (deleted) changeSets.delete(arn);
        return Promise.resolve({ ok: true as const, op: "discard" as const, deleted });
      }
      if (r.op === "plan" && o.refusePlan === true) {
        return Promise.resolve({
          ok: false as const,
          code: "GATE_BOOTSTRAP_CLOSED" as const,
          detail: "the window is over",
        });
      }
      if (r.op === "plan") {
        made += 1;
        const arn = `arn:aws:cloudformation:${REGION}:${ACCOUNT}:changeSet/x/${String(made).padStart(4, "0")}`;
        const planSha = String(made).repeat(64).slice(0, 64);
        // CloudFormation made it to be read; a preview is deleted at once, and answers no change set.
        if (r.preview !== true) {
          changeSets.set(arn, { executed: false });
          planArns.set(planSha, arn);
        }
        return Promise.resolve({
          ok: true as const,
          op: "plan" as const,
          plan: {
            v: 1 as const,
            executor: "gate" as const,
            plan_sha256: planSha,
            stack: r.stack,
            change_set_arn: r.preview === true ? "" : arn,
            release_sha256: VERIFIED.verified.release_sha256,
            template: { file: "wardensec-hub.yaml", raw_sha256: "c".repeat(64), matched: "raw" as const },
            params: [],
            changes_sha256: "d".repeat(64),
            changes: rows().map((c) => ({
              action: c.action,
              logical_id: c.id,
              resource_type: c.type,
              replacement: c.replacement ?? "False",
            })),
            refusals: [],
          },
        });
      }
      stacks.set(HUB, { status: "UPDATE_COMPLETE", release: RELEASE });
      const executed = planArns.get(String(r.plan_sha256)) ?? "";
      const held = changeSets.get(executed);
      if (held !== undefined) held.executed = true;
      return Promise.resolve({
        ok: true as const,
        op: "apply" as const,
        change_set_arn: executed,
        stack: HUB,
      });
    },
  });
  let out: string[] = [];
  let err: string[] = [];
  const deps: SetupDeps = {
    env: { AWS_REGION: REGION, AWS_PROFILE: "example" },
    stdout: (s) => void out.push(s),
    stderr: (s) => void err.push(s),
    exists: () => false,
    isTTY: false,
    now: () => Date.parse("2026-10-31T18:00:00.000Z"),
    sleep: () => Promise.resolve(),
    loader: sdk.loader,
    gate: () => gate,
    releaseDir: () =>
      ({
        release: { verified: VERIFIED.verified, read: (n: string) => TEMPLATES[n] ?? null },
        bytes: { text: VERIFIED.release_text, json: enc("{}"), sigs: [], roots: [], indexes: [] },
      }) as never,
  };
  const run = async (...argv: string[]) => {
    out = [];
    err = [];
    const code = await setupDispatch(["setup", ...argv, "--journal", dir, "--acts", acts], deps);
    return { code, text: out.join(""), errors: err.join("") };
  };
  return { run, sent, stacks, changeSets };
}

/** The first install's list: every resource of the new template is an Add. */
const CREATE_ROWS: Row[] = [
  { action: "Add", id: "StateBucket", type: "AWS::S3::Bucket" },
  { action: "Add", id: "FetchFunction", type: "AWS::Lambda::Function" },
];

const planShaOf = (text: string) => /--plan-sha ([0-9a-f]{64})/.exec(text.replace(/\\\n */g, ""))?.[1] ?? "";

describe("a stack act on a stack that already exists declares the update", () => {
  it("show: MODIFIES the stack, with the change set's Add, Modify (replaced or not) and Remove and the parameter that moves", async () => {
    const h = harness(await stockedBucket());
    const shown = await h.run("show", "--act", ACT_ID);
    expect(shown.code, shown.errors).toBe(0);
    const card = shown.text;
    expect(card).toContain(`MODIFIES stack ${HUB}`);
    expect(card).toContain(`${HUB} already exists (CREATE_COMPLETE). This step does not create it`);
    expect(card.replace(/\s+/g, " ")).toContain(
      "lists 5 changes: 1 added, 3 modified (1 of them replaced or possibly replaced), 1 removed",
    );
    expect(card).toContain("Release: v0.4.0 → v0.4.1");
    expect(card).not.toContain("InstallId:");
    expect(card).not.toMatch(/^CREATES /m);
    expect(card).toMatch(/ADDS {6}to the stack\n.*DescriptionsTable/s);
    expect(card.replace(/\n +/g, " ")).toMatch(/FetchVersion \(AWS::Lambda::Version\): .*Replaced/);
    expect(card.replace(/\n +/g, " ")).toMatch(/StateBucket \(AWS::S3::Bucket\): .*Changed in place/);
    expect(card).toMatch(/REMOVES {4}these stop existing\n.*FeedBucket/s);
    expect(card).toMatch(/COSTS {6}what changes, not a first-install estimate/);
    expect(card).toContain("1 resource added and 1 replaced");
    // Reading changes nothing: the install service planned, and nothing was applied.
    expect(h.sent.map((s) => s.op)).toEqual(["plan"]);
    // It asked for a preview, and the install service's CloudFormation holds no change set after it.
    expect(h.sent.map((s) => s.preview)).toEqual([true]);
    expect(h.changeSets.size).toBe(0);
    // The card does not ask the person to delete anything.
    expect(card).not.toMatch(/delete (it|them|the change set|the preview)|change sets? (is|are) (left|still)/i);
    expect(planShaOf(card)).toMatch(/^[0-9a-f]{64}$/);
  });

  it("a stack that does not exist keeps the first-install card, and the install service is not asked to plan", async () => {
    const h = harness(await stockedBucket(), { hub: null });
    const shown = await h.run("show", "--act", ACT_ID);
    expect(shown.code, shown.errors).toBe(0);
    expect(shown.text).toMatch(/^CREATES {2}in account 123456789012, eu-central-1, as stack wardensec-hub/m);
    expect(shown.text).not.toContain("MODIFIES stack");
    expect(h.sent).toEqual([]);
  });

  it("the plan hash covers the declared list: another change set, another hash", async () => {
    const objects = await stockedBucket();
    const one = await harness(objects).run("show", "--act", ACT_ID);
    const same = await harness(objects).run("show", "--act", ACT_ID);
    const other = await harness(objects, { rows: () => UPDATE_ROWS.slice(0, 4) }).run("show", "--act", ACT_ID);
    expect(planShaOf(same.text)).toBe(planShaOf(one.text));
    expect(planShaOf(other.text)).not.toBe(planShaOf(one.text));
  });

  it("do: applies when CloudFormation reports what the card showed (the live refusal, 58 Modify rows against a first-install card, no longer)", async () => {
    const h = harness(await stockedBucket());
    const shown = await h.run("show", "--act", ACT_ID);
    const done = await h.run("do", "--act", ACT_ID, "--plan-sha", planShaOf(shown.text), "--yes");
    expect(done.errors).not.toContain("NOT_DECLARED");
    expect(done.code, done.errors + done.text).toBe(0);
    expect(done.text).toContain("Changes (5, sha256:");
    expect(done.text).not.toContain("NOT DECLARED");
    expect(h.sent.map((s) => s.op)).toEqual(["plan", "plan", "plan", "apply"]);
    expect(h.stacks.get(HUB)?.status).toBe("UPDATE_COMPLETE");
    // The three plans before the apply (show's, do's two readings) were previews; the fourth is the one applied. Only
    // the change set the apply executed is on the stack, and it is kept.
    expect(h.sent.filter((s) => s.op === "plan").map((s) => s.preview === true)).toEqual([true, true, false]);
    expect([...h.changeSets.values()]).toEqual([{ executed: true }]);
    expect(done.text).not.toMatch(/delete (it|them|the change set|the preview)/i);
  });

  it.each([2, 3])("refuses replacement evidence that changes on plan %i", async (changedAt) => {
    let calls = 0;
    const h = harness(await stockedBucket(), {
      rows: () => {
        calls++;
        return UPDATE_ROWS.map((r) =>
          r.id === "FetchVersion" ? { ...r, replacement: calls < changedAt ? "Conditional" : "True" } : r,
        );
      },
    });
    const shown = await h.run("show", "--act", ACT_ID);
    const done = await h.run("do", "--act", ACT_ID, "--plan-sha", planShaOf(shown.text), "--yes");
    expect(h.sent.map((s) => s.op)).not.toContain("apply");
    expect(done.code).not.toBe(0);
  });

  it("do: refuses, applying nothing, when the change set at apply is not the one the card showed", async () => {
    // The card (two plans: show and do's reading) sees five rows; the plan the gate applies has one more.
    let calls = 0;
    const h = harness(await stockedBucket(), {
      rows: () => {
        calls += 1;
        return calls <= 2 ? UPDATE_ROWS : [...UPDATE_ROWS, { action: "Modify", id: "Sneaked", type: "AWS::IAM::Role" }];
      },
    });
    const shown = await h.run("show", "--act", ACT_ID);
    const done = await h.run("do", "--act", ACT_ID, "--plan-sha", planShaOf(shown.text), "--yes");
    expect(done.code).not.toBe(0);
    expect(done.text + done.errors).toContain("NOT_DECLARED");
    expect(done.text).toContain("Modify Sneaked (AWS::IAM::Role): not declared");
    expect(h.sent.map((s) => s.op)).not.toContain("apply");
    expect(h.stacks.get(HUB)?.release).toBe("v0.4.0");
    // The step refused at NOT_DECLARED deletes the change set it planned, and says so; nothing is left on the stack.
    expect(h.sent.map((s) => s.op)).toContain("discard");
    expect(done.text + done.errors).toContain("Its change set was deleted.");
    expect(h.changeSets.size).toBe(0);
  });

  it("do: refuses the approval when the change set moved between show and do", async () => {
    let calls = 0;
    const h = harness(await stockedBucket(), {
      rows: () => {
        calls += 1;
        return calls === 1 ? UPDATE_ROWS : UPDATE_ROWS.slice(0, 3);
      },
    });
    const shown = await h.run("show", "--act", ACT_ID);
    const done = await h.run("do", "--act", ACT_ID, "--plan-sha", planShaOf(shown.text), "--yes");
    expect(done.code).not.toBe(0);
    expect(h.sent.map((s) => s.op)).not.toContain("apply");
  });

  it("the install service cannot plan the update: show says so and offers no line to approve", async () => {
    const h = harness(await stockedBucket(), { refusePlan: true });
    const shown = await h.run("show", "--act", ACT_ID);
    expect(shown.code).not.toBe(0);
    expect(shown.errors).toContain("could not plan that update: GATE_BOOTSTRAP_CLOSED");
    expect(shown.text.replace(/\\\n */g, "")).not.toMatch(/--plan-sha [0-9a-f]{64}/);
  });
});
