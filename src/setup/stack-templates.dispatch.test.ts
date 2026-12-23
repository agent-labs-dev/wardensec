import { createHash } from "node:crypto";
import { writeFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { buildCatalogue } from "../../tools/acts/index.js";
import { releaseObjectKey, STACK_NAMES } from "../install/contract.js";
import { makeTempDir } from "../testing/__fixtures__/temp.js";
import { clientShaped } from "./__fixtures__/client-shaped.js";
import { confirmedSetupRoute, missingStackError, SdkError, sdkLoader } from "./__fixtures__/sdk.js";
import { recordingAws, verifiedWith } from "./__fixtures__/verified.js";
import { catalogueSha256 } from "./catalogue.js";
import { type SetupDeps, setupDispatch } from "./dispatch.js";
import { stockObjects } from "./stock.js";

// Every stack act submits its template by URL, and that URL must name an object A03 put. Here the release bucket holds
// exactly what A03's own stocking function put, CloudFormation reads a TemplateURL only from that bucket and answers as
// AWS does for a key that is not there, and `setup show` and `setup do` run for every stack act of this release's own
// catalogue through the real dispatcher. A template address built any other way than A03's key fails here.

const enc = (s: string) => new TextEncoder().encode(s);
const sha = (b: Uint8Array) => createHash("sha256").update(b).digest("hex");
const b64 = (b: Uint8Array) => createHash("sha256").update(b).digest("base64");

const REGION = "eu-central-1";
const ACCOUNT = "123456789012";
const BUCKET = `wardensec-release-${ACCOUNT}-abcd2345`;
const RELEASE = "v0.4.1";
const HOST = `${BUCKET}.s3.${REGION}.amazonaws.com`;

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
    capabilities: string[];
    parameters: unknown[];
    nameKey: string;
    defaults?: Record<string, string>;
    fixed?: Record<string, string>;
  };
  disclosure: { changes: { logicalId: string; type: string; action: string }[] };
};

// This release's stack acts as its catalogue builds them. Each act's template is the release file of that name, and
// the catalogue records that file's hash. Parameters and needs are cleared: what is under test is where each act reads
// its template from, not how its values resolve.
const STACK_ACTS = (buildCatalogue({ release: RELEASE }).acts as unknown as FileAct[]).filter(
  (a) => a.kind === "stack",
);
// Each template declares the resources its act's change list adds, so the install service's plan and the template agree.
const TEMPLATES: Record<string, Uint8Array> = Object.fromEntries(
  [...new Set(STACK_ACTS.map((a) => a.stack?.templateFile ?? ""))].map((file) => {
    const resources = Object.fromEntries(
      STACK_ACTS.filter((a) => a.stack?.templateFile === file).flatMap((a) =>
        a.disclosure.changes.map((c) => [c.logicalId, { Type: c.type }]),
      ),
    );
    return [
      file,
      enc(`AWSTemplateFormatVersion: '2010-09-09'\nDescription: ${file}\nResources: ${JSON.stringify(resources)}\n`),
    ];
  }),
);
const ACTS = STACK_ACTS.map((a) => {
  // The template defaults the act states are parameters too, and are cleared with them.
  const { defaults: _cleared, fixed: _decided, ...stack } = a.stack as NonNullable<FileAct["stack"]>;
  return {
    ...a,
    needs: [],
    stack: { ...stack, parameters: [], templateSha256: sha(TEMPLATES[stack.templateFile] as Uint8Array) },
  };
});

// The release the launcher verified: the stack templates by bucket, every other file an image layout, which A03
// leaves to the registry.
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

/** The release bucket after A03: whatever its own stocking function put, and nothing else. */
async function stockedBucket(): Promise<Map<string, Obj>> {
  const objects = new Map<string, Obj>();
  const aws = recordingAws({
    "s3:PutObject": (input) => {
      const key = String(input.Key);
      if (objects.has(key)) throw new SdkError("PreconditionFailed", 412);
      const bytes = input.Body as Uint8Array;
      const version = `v${objects.size + 1}`;
      objects.set(key, { bytes, version });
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

function s3Missing(key: string): Error {
  // CloudFormation's own answer for a TemplateURL whose object is not there.
  return Object.assign(new Error(`S3 object does not exist. Bucket: ${BUCKET}, Key: ${key}. Error: NoSuchKey`), {
    name: "ValidationError",
    $metadata: { httpStatusCode: 400 },
  });
}

// An ECS step is walked from saved ECS answers, with the release the signed index admits.
const ECS_ANSWERS = { ...ANSWERS, v: 3, hosting: "ecs", cluster: undefined };
const onEcs = (id: string): boolean => id.endsWith("e");

function harness(objects: Map<string, Obj>, hosting: "eks" | "ecs" = "eks") {
  const dir = makeTempDir("warden-templates-");
  writeFileSync(join(dir, "answers.json"), JSON.stringify(hosting === "ecs" ? ECS_ANSWERS : ANSWERS), "utf8");
  if (hosting === "ecs") writeFileSync(join(dir, "hosting.json"), JSON.stringify({ v: 1, hosting: "ecs" }), "utf8");
  const body = { v: 1 as const, release: RELEASE, acts: ACTS };
  const acts = join(dir, "acts.json");
  writeFileSync(acts, JSON.stringify({ ...body, sha256: catalogueSha256(body as never) }), "utf8");
  const applied = new Set<string>();
  const templateUrls: string[] = [];
  const capsOf = (key: string): string[] =>
    ACTS.find((a) => releaseObjectKey(a.stack.templateSha256) === key)?.stack.capabilities ?? [];
  const sdk = sdkLoader({
    "sns:ListSubscriptionsByTopic": confirmedSetupRoute(ANSWERS.firstOperatorEmail),
    "cloudformation:DescribeStacks": (input) => {
      const name = String(input.StackName);
      if (name === "wardensec-base") {
        return {
          Stacks: [
            { StackStatus: "CREATE_COMPLETE", Outputs: [{ OutputKey: "ReleaseBucketName", OutputValue: BUCKET }] },
          ],
        };
      }
      if (!applied.has(name)) throw missingStackError(name);
      return {
        Stacks: [
          {
            StackId: `arn:aws:cloudformation:${REGION}:${ACCOUNT}:stack/${name}/1111`,
            StackName: name,
            StackStatus: "CREATE_COMPLETE",
          },
        ],
      };
    },
    "cloudformation:GetTemplateSummary": (input) => {
      const url = new URL(String(input.TemplateURL));
      templateUrls.push(url.toString());
      const key = url.pathname.slice(1);
      if (url.host !== HOST || !objects.has(key)) throw s3Missing(key);
      return { Parameters: [], Capabilities: capsOf(key) };
    },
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
  // Before genesis the install gate plans and applies in its bootstrap window: AWS's list is the act's own.
  const gateCalls: string[] = [];
  let planned = "";
  const gate = clientShaped({
    executor: "gate" as const,
    send(request: unknown) {
      const r = request as { op: string; stack: string };
      gateCalls.push(`${r.op} ${r.stack}`);
      const act = ACTS.find((a) => STACK_NAMES[a.stack.nameKey as keyof typeof STACK_NAMES] === r.stack);
      if (r.op === "plan") {
        planned = r.stack;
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
            params: [],
            changes_sha256: "d".repeat(64),
            // CloudFormation creates every resource the template declares, including those of a shared template.
            changes: [
              ...new Map(
                ACTS.filter((a) => a.stack.templateFile === act?.stack.templateFile)
                  .flatMap((a) => a.disclosure.changes)
                  .map((c) => [c.logicalId, c] as const),
              ).values(),
            ].map((c) => ({
              action: c.action,
              logical_id: c.logicalId,
              resource_type: c.type,
              replacement: "False",
            })),
            refusals: [],
          },
        });
      }
      applied.add(planned);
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
    now: () => Date.parse("2026-10-23T10:00:00.000Z"),
    sleep: () => Promise.resolve(),
    loader: sdk.loader,
    gate: () => gate,
    releaseDir: () =>
      ({
        release: { verified: VERIFIED.verified, read: (n: string) => TEMPLATES[n] ?? null },
        bytes: {
          text: VERIFIED.release_text,
          json: enc("{}"),
          sigs: [],
          roots: [],
          indexes: hosting === "ecs" ? [{ serial: 2, bytes: enc("index 2") }] : [],
          ...(hosting === "ecs" ? { bootstrapEligible: true } : {}),
        },
      }) as never,
  };
  const run = async (...argv: string[]) => {
    out = [];
    err = [];
    const code = await setupDispatch(["setup", ...argv, "--journal", dir, "--steps", acts], deps);
    return { code, text: out.join(""), errors: err.join("") };
  };
  return { run, templateUrls, gateCalls, applied };
}

// A17 and A18 are not applied by `setup do` before genesis: A17 waits on the authority ledger's decision and is then
// deployed by the install gate's bell, which reads the template at this same key (src/gate/apply/copies.ts), and A18
// moves a founded generation through the administrator's door (src/setup/a18.test.ts holds its TemplateURL to this
// key). Before genesis their `do` stops at its own refusal, before any template is read.
const DO_AFTER_GENESIS: Readonly<Record<string, string>> = {
  A17: "A17 is refused: The ledger could not be read",
  A18: "holds no first signature yet",
};

describe("every stack step reads its template where A03 loaded it", () => {
  it("covers this release's stack steps", () => {
    expect(ACTS.map((a) => a.id)).toEqual([
      "A05",
      "A05e",
      "A06",
      "A06b",
      "A07",
      "A08",
      "A10",
      "A10b",
      "A11e",
      "A17",
      "A18",
    ]);
  });

  for (const act of ACTS) {
    it(`${act.id}: show and do plan from the object A03 put`, async () => {
      const objects = await stockedBucket();
      const h = harness(objects, onEcs(act.id) ? "ecs" : "eks");
      const shown = await h.run("show", "--step", act.id);
      expect(shown.code, shown.errors).toBe(0);
      const planSha = /--plan-sha ([0-9a-f]{64})/.exec(shown.text)?.[1] ?? "";
      const done = await h.run("do", "--step", act.id, "--plan-sha", planSha, "--yes");
      expect(done.errors).not.toContain("cannot read the template");
      const refusal = DO_AFTER_GENESIS[act.id];
      if (refusal === undefined) {
        expect(done.code, done.errors).toBe(0);
        expect(h.applied.has(STACK_NAMES[act.stack.nameKey as keyof typeof STACK_NAMES])).toBe(true);
      } else {
        expect(done.code).toBe(65);
        expect(done.errors).toContain(refusal);
      }
      expect(h.templateUrls.length).toBeGreaterThan(0);
      for (const url of h.templateUrls) {
        expect(url).toBe(`https://${HOST}/${releaseObjectKey(act.stack.templateSha256)}`);
        expect(objects.has(new URL(url).pathname.slice(1))).toBe(true);
      }
    });
  }

  it("refuses with AWS's reason when the template is not loaded, and does not send the person to their answers", async () => {
    const objects = await stockedBucket();
    const act = ACTS.find((a) => a.id === "A05") as (typeof ACTS)[number];
    const key = releaseObjectKey(act.stack.templateSha256);
    objects.delete(key);
    const h = harness(objects);
    const shown = await h.run("show", "--step", "A05");
    expect(shown.code).toBe(65);
    expect(shown.errors).toContain("Warden cannot read the template A05 would submit");
    expect(shown.errors).toContain("AWS answered ValidationError (S3 answered NoSuchKey) for");
    expect(shown.errors).toContain(`https://${HOST}/${key}`);
    expect(shown.errors).toContain("A03's row, R0c, says whether this release is loaded");
    expect(shown.errors).not.toMatch(/warden setup answers|releaseBucket/);
    const done = await h.run("do", "--step", "A05", "--plan-sha", "f".repeat(64), "--yes");
    expect(done.code).toBe(65);
    expect(done.errors).toContain("(S3 answered NoSuchKey)");
    expect(h.gateCalls).toEqual([]);
  });
});
