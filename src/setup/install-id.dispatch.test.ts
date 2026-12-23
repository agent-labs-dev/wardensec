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

// The install's id through the real dispatcher, with nothing injected: `setup show` and `setup do` of the cluster and
// hub acts over an estate that holds only what A02 made. Each act here keeps its InstallId parameter, which the plan
// hash covers, so an id drawn per run makes `show` and `do` plan two different things and `do` refuses the approval.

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

const PICKED = ["A05", "A06"];
const PICKED_ACTS = (buildCatalogue({ release: RELEASE }).acts as unknown as FileAct[]).filter((a) =>
  PICKED.includes(a.id),
);
// Each template declares the resources its act's change list adds, so the install service's plan and the template agree.
const TEMPLATES: Record<string, Uint8Array> = Object.fromEntries(
  PICKED_ACTS.map((a) => [
    a.stack?.templateFile ?? "",
    enc(
      `AWSTemplateFormatVersion: '2010-09-09'\nDescription: ${a.stack?.templateFile ?? ""}\nResources: ${JSON.stringify(
        Object.fromEntries(a.disclosure.changes.map((c) => [c.logicalId, { Type: c.type }])),
      )}\n`,
    ),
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
      parameters: [{ name: "InstallId", from: "installId" }],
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

/** The estate A02 leaves: the base and the three stacks beside it, each carrying `ids[stack]` (default the base's). */
function harness(objects: Map<string, Obj>, stacks: Readonly<Record<string, string>>) {
  const dir = makeTempDir("warden-install-id-");
  writeFileSync(join(dir, "answers.json"), JSON.stringify(ANSWERS), "utf8");
  const body = { v: 1 as const, release: RELEASE, acts: ACTS };
  const acts = join(dir, "acts.json");
  writeFileSync(acts, JSON.stringify({ ...body, sha256: catalogueSha256(body as never) }), "utf8");
  const live = new Map(Object.entries(stacks));
  const submitted: Record<string, string>[] = [];
  const sdk = sdkLoader({
    "sns:ListSubscriptionsByTopic": confirmedSetupRoute(ANSWERS.firstOperatorEmail),
    "cloudformation:DescribeStacks": (input) => {
      const name = String(input.StackName);
      const id = live.get(name);
      if (id === undefined)
        throw Object.assign(new SdkError("ValidationError", 400), { message: `Stack with id ${name} does not exist` });
      return {
        Stacks: [
          {
            StackId: `arn:aws:cloudformation:${REGION}:${ACCOUNT}:stack/${name}/1111`,
            StackName: name,
            StackStatus: "CREATE_COMPLETE",
            CreationTime: new Date("2026-10-31T17:00:00.000Z"),
            Parameters: [{ ParameterKey: "InstallId", ParameterValue: id }],
            Outputs: name === STACK_NAMES.base ? [{ OutputKey: "ReleaseBucketName", OutputValue: BUCKET }] : [],
          },
        ],
      };
    },
    "cloudformation:GetTemplateSummary": () => ({
      Parameters: [{ ParameterKey: "InstallId" }],
      Capabilities: ["CAPABILITY_NAMED_IAM"],
    }),
    "cloudformation:DescribeStackResources": () => ({ StackResources: [] }),
    "cloudformation:DescribeStackEvents": () => ({ StackEvents: [] }),
    "s3:GetObject": (input) => {
      const o = input.Bucket === BUCKET ? objects.get(String(input.Key)) : undefined;
      if (o === undefined) throw new SdkError("NoSuchKey", 404);
      return { Body: { transformToByteArray: () => Promise.resolve(o.bytes) }, VersionId: o.version };
    },
    "s3:HeadObject": (input) => {
      const o = input.Bucket === BUCKET ? objects.get(String(input.Key)) : undefined;
      if (o === undefined) throw new SdkError("NotFound", 404);
      return { VersionId: o.version, ChecksumSHA256: b64(o.bytes), ServerSideEncryption: "AES256" };
    },
  });
  let planned = "";
  const gate = clientShaped({
    executor: "gate" as const,
    send(request: unknown) {
      const r = request as { op: string; stack: string; keeper_params?: Record<string, string> };
      const act = ACTS.find((a) => STACK_NAMES[a.stack.nameKey as keyof typeof STACK_NAMES] === r.stack);
      if (r.op === "plan") {
        planned = r.stack;
        submitted.push({ ...(r.keeper_params ?? {}) });
        return Promise.resolve({
          ok: true as const,
          op: "plan" as const,
          plan: {
            v: 1 as const,
            executor: "gate" as const,
            plan_sha256: "e".repeat(64),
            stack: r.stack,
            change_set_arn: `arn:aws:cloudformation:${REGION}:${ACCOUNT}:changeSet/x/2222`,
            release_sha256: VERIFIED.verified.release_sha256,
            template: {
              file: act?.stack.templateFile ?? "",
              raw_sha256: act?.stack.templateSha256 ?? "",
              matched: "raw" as const,
            },
            // The install service reads the install id from the base itself, as AWS will receive it.
            params: Object.entries({ ...(r.keeper_params ?? {}), InstallId: INSTALL }).map(([name, value]) => ({
              name,
              class: "derived" as const,
              value_sha256: sha(enc(value)),
              shown: null,
              source: "read" as const,
              record_ref: null,
            })),
            changes_sha256: "d".repeat(64),
            changes: (act?.disclosure.changes ?? []).map((c) => ({
              action: c.action,
              logical_id: c.logicalId,
              resource_type: c.type,
              replacement: "False",
            })),
            refusals: [],
          },
        });
      }
      live.set(planned, INSTALL);
      return Promise.resolve({
        ok: true as const,
        op: "apply" as const,
        change_set_arn: `arn:aws:cloudformation:${REGION}:${ACCOUNT}:changeSet/x/2222`,
        stack: planned,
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
  return { run, live };
}

const AFTER_A02: Readonly<Record<string, string>> = {
  "wardensec-base": INSTALL,
  "wardensec-base-deploy": INSTALL,
  "wardensec-release": INSTALL,
  "wardensec-gate": INSTALL,
};
const planShaOf = (text: string) => /--plan-sha ([0-9a-f]{64})/.exec(text)?.[1] ?? "";

describe("every act after A02 reads the install's id from the base", () => {
  for (const id of PICKED) {
    const act = ACTS.find((a) => a.id === id) as (typeof ACTS)[number];
    const stack = STACK_NAMES[act.stack.nameKey as keyof typeof STACK_NAMES];

    it(`${id}: two shows over the same estate plan the same hash, with the base's id`, async () => {
      const h = harness(await stockedBucket(), AFTER_A02);
      const one = await h.run("show", "--act", id);
      const two = await h.run("show", "--act", id);
      expect(one.code, one.errors).toBe(0);
      expect(planShaOf(one.text)).toMatch(/^[0-9a-f]{64}$/);
      expect(planShaOf(two.text)).toBe(planShaOf(one.text));
      expect(one.text).toContain("read from stack wardensec-base, where A02 drew it");
      expect(one.text).not.toContain("drawn now");
    });

    it(`${id}: show then do is approved, and the stack is made with the base's id`, async () => {
      const h = harness(await stockedBucket(), AFTER_A02);
      const shown = await h.run("show", "--act", id);
      const done = await h.run("do", "--act", id, "--plan-sha", planShaOf(shown.text), "--yes");
      expect(done.errors).not.toContain("The plan changed since that hash was taken");
      expect(done.code, done.errors).toBe(0);
      expect(h.live.get(stack)).toBe(INSTALL);
    });

    it(`${id}: refused, naming the stacks and their ids, when a stack disagrees with the base`, async () => {
      const h = harness(await stockedBucket(), { ...AFTER_A02, "wardensec-gate": "yr7s73ms" });
      const shown = await h.run("show", "--act", id);
      expect(shown.code).toBe(65);
      expect(shown.errors).toContain(
        "stack wardensec-base carries install zdwjx3gv, but wardensec-gate carries yr7s73ms",
      );
      expect(shown.errors).not.toContain("--parameter InstallId=<value>");
      expect(shown.text).not.toMatch(/--plan-sha [0-9a-f]{64}/);
    });

    it(`${id}: refused with no base, and draws nothing`, async () => {
      const h = harness(await stockedBucket(), {});
      const shown = await h.run("show", "--act", id);
      expect(shown.code).toBe(65);
      expect(shown.text).not.toMatch(/--plan-sha [0-9a-f]{64}/);
    });
  }
});
