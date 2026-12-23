import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it, vi } from "vitest";
import { z } from "zod";
import { buildCatalogue } from "../../tools/acts/index.js";
import { parseTemplate } from "../../tools/cfn.js";
import { pinned } from "../../tools/pinned.js";
import { RELEASE_STACK, STACK_NAMES } from "../install/contract.js";
import { ExitCode } from "../model/exit.js";
import { stockKey } from "../release/stock.js";
import { content, dirWithImage, fakeEcr } from "./__fixtures__/registry-image.js";
import { dg, enc, hashOf, registerProtectedRegistryJourneys } from "./__fixtures__/registry-journeys.js";
import type { Call } from "./__fixtures__/verified.js";
import { readStockRow, walkA03 } from "./a03.js";
import { goAccount, installedEcsStock, requestedStackName } from "./bootstrap/__fixtures__/go-account.js";
import { GO_RESUME_EXIT } from "./go.js";
import { GO_PUBLIC_RETRY_REPLY } from "./go-output.js";
import { verifyJournal } from "./journal.js";
import { chartRepository, imageRepository, PART_BYTES, stockRegistry } from "./registry.js";

// Blobs, manifests, then index; PutImage carries exact bytes; a fake that rewrites a
// manifest is caught by the read-back; only the two repositories.

vi.mock("../authority/kernel/data/license-keys.json", async () =>
  (await import("../testing/license-keys.js")).testLicenseKeyModule(),
);

// Every goAccount builds the acts catalogue; the first build pays seconds of deploy-policy generation. Pay it at
// import so it never lands inside a test's timeout (tools/acts/index.ts builds once per process).
buildCatalogue({ release: "v1.4.2" });

const ACCOUNT = "111122223333";
const INSTALL = "abcd2345";
const deps = (aws: ReturnType<typeof fakeEcr>["aws"], blobs: Map<string, Uint8Array>) => ({
  aws,
  account: ACCOUNT,
  installId: INSTALL,
  source: { blob: (d: string) => blobs.get(d) ?? null },
});
const writes = (calls: readonly Call[]) =>
  calls.filter((c) => !["BatchCheckLayerAvailability", "BatchGetImage"].includes(c.action));

describe("stockRegistry", () => {
  it("uploads blobs, then the platform manifests, then the index, and reads every one back", async () => {
    const c = content();
    const { aws } = fakeEcr();
    const out = await stockRegistry(deps(aws, c.blobs), c.release);
    expect(out.ok).toBe(true);
    const imagePuts = aws.calls
      .map((x, i) => ({ ...x, i }))
      .filter((x) => x.action === "PutImage" && x.input.repositoryName === imageRepository(INSTALL));
    expect(imagePuts.map((x) => x.input.imageDigest)).toEqual([c.amd.manifest, c.arm.manifest, c.index]);
    const lastBlob = Math.max(
      ...aws.calls
        .map((x, i) => ({ ...x, i }))
        .filter((x) => x.action === "CompleteLayerUpload" && x.input.repositoryName === imageRepository(INSTALL))
        .map((x) => x.i),
    );
    expect(imagePuts.every((x) => x.i > lastBlob)).toBe(true);
    expect(aws.calls.at(-1)?.action).toBe("BatchGetImage");
  });

  it("puts each manifest by its exact bytes with its digest", async () => {
    const c = content();
    const { aws } = fakeEcr();
    await stockRegistry(deps(aws, c.blobs), c.release);
    for (const put of aws.calls.filter((x) => x.action === "PutImage")) {
      const original = c.blobs.get(String(put.input.imageDigest));
      expect(put.input.imageManifest).toBe(Buffer.from(original ?? []).toString("utf8"));
    }
    expect(aws.calls.filter((x) => x.action === "PutImage")).toHaveLength(4);
  });

  it("uploads a large blob in 20 MiB parts with exact byte ranges", async () => {
    const c = content({ big: true });
    const { aws } = fakeEcr();
    await stockRegistry(deps(aws, c.blobs), c.release);
    const all = aws.calls.filter((x) => x.action === "UploadLayerPart");
    const bigId = all.find((x) => x.input.partFirstByte === PART_BYTES)?.input.uploadId;
    const parts = all.filter((x) => x.input.uploadId === bigId);
    expect(parts.map((p) => [p.input.partFirstByte, p.input.partLastByte])).toEqual([
      [0, PART_BYTES - 1],
      [PART_BYTES, 2 * PART_BYTES - 1],
      [2 * PART_BYTES, 2 * PART_BYTES + 16],
    ]);
  });

  it("catches a registry that rewrites a manifest, by the read-back, with exit 65", async () => {
    const c = content();
    const { aws } = fakeEcr({ rewrite: true });
    const out = await stockRegistry(deps(aws, c.blobs), c.release);
    expect(out).toMatchObject({ ok: false, code: "REGISTRY_MANIFEST_INVALID", exit: 65 });
  });

  it("names only the two repositories, in the caller's own account", async () => {
    const c = content();
    const { aws } = fakeEcr();
    await stockRegistry(deps(aws, c.blobs), c.release);
    const repos = new Set(aws.calls.map((x) => x.input.repositoryName));
    expect(repos).toEqual(new Set([imageRepository(INSTALL), chartRepository(INSTALL)]));
    expect(aws.calls.every((x) => x.service === "ecr" && x.input.registryId === ACCOUNT)).toBe(true);
    expect(() => imageRepository("../other")).toThrow();
  });

  it("uploads and puts nothing on a re-run", async () => {
    const c = content();
    const { aws } = fakeEcr();
    await stockRegistry(deps(aws, c.blobs), c.release);
    const before = aws.calls.length;
    const again = await stockRegistry(deps(aws, c.blobs), c.release);
    expect(again).toEqual({ ok: true, uploaded: [], put: [] });
    expect(writes(aws.calls.slice(before))).toEqual([]);
  });

  it("refuses a source blob that is not its digest, and an index that names other manifests, before any write", async () => {
    const c = content();
    const { aws } = fakeEcr();
    const tampered = new Map(c.blobs);
    tampered.set(c.arm.manifest, enc("{}"));
    expect(await stockRegistry(deps(aws, tampered), c.release)).toMatchObject({ code: "REGISTRY_MANIFEST_INVALID" });
    expect(writes(aws.calls)).toEqual([]);

    const other = enc(`{"schemaVersion":2,"manifests":[{"digest":"sha256:${"0".repeat(64)}"}]}`);
    const badIndex = new Map(c.blobs);
    badIndex.set(dg(other), other);
    const release = { ...c.release, text: { ...c.release.text, image: { ...c.release.text.image, index: dg(other) } } };
    expect(await stockRegistry(deps(aws, badIndex), release)).toMatchObject({ code: "REGISTRY_MANIFEST_INVALID" });
    expect(writes(aws.calls)).toEqual([]);
  });
});

describe("ordinary ECS release stock", () => {
  it("refuses a release without a signed amd64 image before opening an AWS session", async () => {
    const h = installedEcsStock();
    Reflect.deleteProperty(h.dir.release.verified.text.image.platforms, "linux/amd64");
    expect(await h.run("show", "--step", "A03", "--launcher-local-only")).toBe(65);
    expect(h.text()).toContain("signed Linux x86-64 (linux/amd64) image");
    expect(h.calls).toEqual([]);
  });

  it("selects the scoped role locally, binds show and do to the sealed stacks and stocks both image platforms", async () => {
    const h = installedEcsStock();
    const show = ["show", "--step", "A03"];
    expect(await h.run(...show, "--launcher-local-only")).toBe(77);
    expect(h.calls).toEqual([]);
    expect(await h.run(...show), h.text()).toBe(0);
    const sha = /Plan SHA-256 ([0-9a-f]{64})/.exec(h.text())?.[1];
    assert(sha);
    expect(h.ecr.objects.size).toBe(0);
    const approve = (hash: string) => h.run("do", "--step", "A03", "--plan-sha", hash, "--yes");
    expect(await approve("0".repeat(64))).not.toBe(0);
    expect(h.ecr.repos.size).toBe(0);
    expect(await approve(sha), h.text()).toBe(0);
    expect(h.text()).toContain("Release and image stock verified");
    expect(h.ecr.repos.get(imageRepository(INSTALL))?.images.size).toBe(3);
    expect(h.calls.some((c) => c.service === "eks")).toBe(false);
  });
  it("resumes the approved A03 after an interrupted write and verifies the completed stock", async () => {
    const h = installedEcsStock(true);
    expect(await h.run("show", "--step", "A03")).toBe(0);
    const hash = /Plan SHA-256 ([0-9a-f]{64})/.exec(h.text())?.[1];
    assert(hash);
    const retry = () => h.run("do", "--step", "A03", "--plan-sha", hash, "--yes");
    expect(await retry()).not.toBe(0);
    expect(h.ecr.objects.size).toBe(1);
    expect(h.text()).not.toContain("A03 is done");
    const [first] = h.ecr.objects.keys();
    assert(first);
    const checksum = h.ecr.objects.get(first);
    expect(await retry(), h.text()).toBe(0);
    expect(h.ecr.objects.get(first)).toBe(checksum);
    expect(h.text()).toContain("Release and image stock verified");
  });
  it("requires the protected stock manifest checksum on final readback", async () => {
    const h = installedEcsStock();
    expect(await h.run("show", "--step", "A03")).toBe(0);
    const hash = /Plan SHA-256 ([0-9a-f]{64})/.exec(h.text())?.[1];
    assert(hash);
    h.corruptManifest();
    expect(await h.run("do", "--step", "A03", "--plan-sha", hash, "--yes")).not.toBe(0);
    expect(h.text()).toContain("checksum differs");
    expect(h.text()).not.toContain("Release and image stock verified");
    expect(h.text()).not.toContain("A03 is done");
  });
  it("refuses an administrator, an open release store or an install service not made for ECS before stocking", async () => {
    for (const fault of ["caller", "seal", "release", "hosting", "node"]) {
      const h = installedEcsStock();
      if (fault === "caller") h.identity.Arn = `arn:aws:iam::${ACCOUNT}:user/operator`;
      if (fault === "seal") {
        const principal = h.stacks[RELEASE_STACK]?.Parameters.find((p) => p.ParameterKey === "BootstrapPrincipalArn");
        assert(principal);
        principal.ParameterValue = "operator";
      }
      if (fault === "node") {
        const node = h.stacks[RELEASE_STACK]?.Parameters.find((p) => p.ParameterKey === "NodeRoleArn");
        assert(node);
        node.ParameterValue = `arn:aws:iam::${ACCOUNT}:role/Node`;
      }
      if (fault === "release") {
        const zip = h.stacks[STACK_NAMES.gate]?.Parameters.find((p) => p.ParameterKey === "GateZipSha256");
        assert(zip);
        zip.ParameterValue = "0".repeat(64);
      }
      if (fault === "hosting") {
        const hosting = h.stacks[STACK_NAMES.gate]?.Parameters.find((p) => p.ParameterKey === "Hosting");
        assert(hosting);
        hosting.ParameterValue = "eks";
      }
      expect(await h.run("show", "--step", "A03")).not.toBe(0);
      expect(h.ecr.objects.size).toBe(0);
      expect(h.ecr.repos.size).toBe(0);
    }
  });
});

describe("A03 with installer import", () => {
  const bucket = `wardensec-release-${ACCOUNT}-${INSTALL}`;
  const run = (dir: ReturnType<typeof dirWithImage>, aws: ReturnType<typeof fakeEcr>["aws"]) =>
    walkA03({
      dir,
      aws,
      bucket,
      account: ACCOUNT,
      installId: INSTALL,
      ask: () => Promise.resolve("A03"),
      say: () => undefined,
    });

  it("imports the index, both platform manifests and blobs into the local repository, then stocks the release", async () => {
    const dir = dirWithImage();
    const { aws, repos, objects } = fakeEcr();
    const release = dir.release.verified;
    const key = stockKey(release.release_sha256);
    const at = {
      bucket,
      account: ACCOUNT,
      releaseSha256: release.release_sha256,
      image: { installId: INSTALL, signed: release.text.image },
    };
    expect((await readStockRow(aws, at, new Date(0))).status).toBe("needs_you");
    expect(await run(dir, aws)).toMatchObject({ ok: true });
    const repo = repos.get(imageRepository(INSTALL));
    expect(repo?.images.size).toBe(3);
    expect(repo?.blobs.size).toBe(4);
    expect([...repos.keys()]).toEqual([imageRepository(INSTALL)]);
    expect(aws.calls.at(-1)?.input.Key).toBe(key);
    expect(objects.has(key)).toBe(true);
    expect((await readStockRow(aws, at, new Date(0))).status).toBe("done");
    const calls = aws.calls.length;
    expect(await run(dir, aws)).toMatchObject({ ok: true });
    expect(writes(aws.calls.slice(calls)).filter((c) => c.service === "ecr")).toEqual([]);
    repo?.images.delete(release.text.image.index);
    expect(await readStockRow(aws, at, new Date(0))).toMatchObject({
      status: "needs_you",
      summary: expect.stringContaining("RELEASE_IMAGE_MISSING"),
    });
  });

  it("can resume an import interrupted after the platforms, before publishing stock", async () => {
    const dir = dirWithImage();
    const { aws, repos, objects } = fakeEcr({ failIndexOnce: true });
    const key = stockKey(dir.release.verified.release_sha256);
    expect(await run(dir, aws)).toMatchObject({ ok: false, code: "RELEASE_IMAGE_MISSING" });
    expect(objects.has(key)).toBe(false);
    expect(repos.get(imageRepository(INSTALL))?.images.size).toBe(2);
    const before = aws.calls.length;
    expect(await run(dir, aws)).toMatchObject({ ok: true });
    expect(
      writes(aws.calls.slice(before))
        .filter((c) => c.service === "ecr")
        .map((c) => c.action),
    ).toEqual(["PutImage"]);
    expect(objects.has(key)).toBe(true);
  });

  it.each(["absent", "corrupt", "missing-layer", "wrong-platform"] as const)(
    "refuses %s content before any ECR or S3 write",
    async (failure) => {
      const target = dirWithImage({
        missing: failure === "missing-layer",
        wrongArch: failure === "wrong-platform",
      });
      const dir =
        failure === "absent" || failure === "corrupt"
          ? {
              ...target,
              release: {
                ...target.release,
                read: (name: string) =>
                  name === "image-linux-arm64.oci.tar"
                    ? failure === "absent"
                      ? null
                      : enc("altered")
                    : target.release.read(name),
              },
            }
          : target;
      const { aws } = fakeEcr();
      expect(await run(dir, aws)).toMatchObject({ ok: false, code: "RELEASE_IMAGE_INTEGRITY" });
      expect(aws.calls).toEqual([]);
    },
  );
});

describe("ECS whole-walk approval with shipped deployment template pins", () => {
  it.each(["route53-here", "elsewhere"] as const)(
    "discloses the fresh %s estate before offering approval",
    async (dns) => {
      const h = goAccount(false, false, undefined, "ecs", [], { dns, protected: true });
      try {
        const plan = await h.run({ tty: true });
        expect(plan.code, plan.errors).toBe(0);
        const hub = plan.text.split(/^ {2}A06 {2}The hub/m)[1]?.split(/^ {2}A06c {2}/m)[0];
        expect(hub).toContain("NoticeTopic (AWS::SNS::Topic)");
        expect(hub).not.toContain("(AWS::EC2::VPCEndpoint)");
        expect(hub?.replace(/\s+/g, " ")).toContain("the interface endpoints A05e builds for Warden");
        expect(plan.text).toContain("OwnVpc (AWS::EC2::VPC)");
        expect(plan.text.includes("PublicZone (AWS::Route53::HostedZone)")).toBe(dns === "elsewhere");
        expect(plan.text.includes("ZFIXTURE123")).toBe(dns === "route53-here");
        expect(hashOf(plan.text)).toHaveLength(64);
        expect(h.estate.stacks.size).toBe(0);
        expect(
          [...h.estate.aws.calls, ...h.admin.calls].filter(({ action }) =>
            /^(Create|Execute|Put|Update|Delete|Assume)/.test(action),
          ),
        ).toEqual([]);
      } finally {
        h.restore();
      }
    },
  );

  it.each(["catalogue", "hub"] as const)("withholds approval if the signed %s bytes were altered", async (tamper) => {
    const h = goAccount(false, false, undefined, "ecs", [], { dns: "elsewhere", tamper });
    try {
      const plan = await h.run({ tty: true });
      expect(plan.code).toBe(65);
      expect(plan.errors).toContain("A06: the resources from the verified template could not be determined.");
      expect(plan.text).not.toContain("--plan-sha");
      expect(
        [...h.estate.aws.calls, ...h.admin.calls].filter(({ action }) =>
          /^(Create|Execute|Put|Update|Delete|Assume)/.test(action),
        ),
      ).toEqual([]);
    } finally {
      h.restore();
    }
  });

  it("withholds approval when a signed runtime template introduces an uncertain retained resource", async () => {
    const h = goAccount(false, false, undefined, "ecs", [], {
      dns: "elsewhere",
      protected: true,
      uncertainRuntime: true,
    });
    try {
      const plan = await h.run({ tty: true });
      expect(plan.code).toBe(65);
      expect(plan.errors).toContain("AppSubnetA: its existing properties change and replacement cannot be ruled out");
      expect(plan.text).not.toContain("--plan-sha");
      expect(h.estate.stacks.size).toBe(0);
    } finally {
      h.restore();
    }
  });

  it("names a new shipped runtime parameter without an approval class", async () => {
    const h = goAccount(false, false, undefined, "ecs", [], {
      dns: "elsewhere",
      protected: true,
      unboundRuntime: true,
    });
    try {
      const plan = await h.run({ tty: true });
      expect(plan.code).toBe(65);
      expect(plan.errors).toContain("UnboundSetting is outside the approved runtime settings");
      expect(plan.text).not.toContain("--plan-sha");
      expect(h.estate.stacks.size).toBe(0);
    } finally {
      h.restore();
    }
  });

  it.each(["source", "built", "stale signer parameter"] as const)(
    "settles the signer parameters against the %s template after resuming at A10",
    async (mode) => {
      const h = goAccount(false, false, undefined, "ecs", [], {
        dns: "route53-here",
        protected: true,
        wholeWalk: true,
        ...(mode === "source" ? { sourceEdge: true } : {}),
        ...(mode === "stale signer parameter" ? { staleSignerParameter: true } : {}),
      });
      try {
        const first = "ab".repeat(12);
        const fresh = "cd".repeat(12);
        const expires = new Date(h.now() + 3_600_000).toISOString();
        const plan = await h.run({ tty: true, view: "compact", approve: true, runId: `${first}:plan`, expires });
        expect(plan.code, plan.errors).toBe(74);
        const [sha] = readFileSync(join(h.root, `go-${first}.sha`), "utf8").split(" ");
        assert(sha);
        const foundations = await h.run({ sha, runId: `${first}:0`, expires });
        expect(foundations.code, foundations.errors).toBe(GO_RESUME_EXIT);
        const installer = { sha, runId: `${first}:0`, expires, installer: true, approvedBootstrap: true as const };
        const paused = await h.run({ ...installer, interruptBefore: "A10" });
        expect(h.parameterViolations).toEqual([]);
        expect(paused.interrupted, paused.errors).toBe(true);
        const jobs = () =>
          [...h.signing.calls, ...h.installer.calls].filter(({ action }) => action === "StartSigningJob");
        expect(jobs()).toEqual([]);
        const renewed = await h.run({ sha, runId: `${fresh}:plan`, expires });
        expect(renewed.code, renewed.errors).toBe(74);
        const resumed = { ...installer, runId: `${fresh}:0` };
        if (mode === "built") {
          h.denySigning(true);
          const refused = await h.run(resumed);
          expect(refused.code, refused.errors).toBe(ExitCode.CONFIG_INVALID);
          expect(refused.errors).toContain("SIGNER_SETTLEMENT_REFUSED");
          expect(refused.errors).toContain("the signing job");
          expect(refused.errors).toContain(sha);
          expect(refused.errors.match(/ setup go /g), refused.errors).toHaveLength(1);
          expect(refused.errors).not.toContain("warden uninstall");
          expect(h.estate.stacks.has(STACK_NAMES.edge)).toBe(false);
          h.denySigning(false);
          h.throttleSigning(true);
          const throttled = await h.run(resumed);
          expect(throttled.code, throttled.errors).toBe(GO_PUBLIC_RETRY_REPLY);
          expect(throttled.errors).toContain("SIGNER_SETTLEMENT_RETRY");
          expect(throttled.errors).toContain(sha);
          expect(h.estate.stacks.has(STACK_NAMES.edge)).toBe(false);
          h.throttleSigning(false);
        }
        const a10 = await h.run({ ...resumed, interruptBefore: "A10b" });
        if (mode === "stale signer parameter") {
          const output = `${a10.text}\n${a10.errors}`;
          expect(a10.code).toBe(1);
          expect(h.parameterViolations).toContainEqual(expect.stringContaining("SignerSignedKey"));
          expect(output).toContain("AWS message: Parameter 'SignerSignedKey' must match pattern ^code/[0-9a-f]{64}$");
          expect(output).toContain("Running this release again will stop at the same place");
          const stopped = output.slice(output.indexOf("AWS operation: cloudformation:CreateChangeSet"));
          expect(stopped).not.toContain("warden setup go");
          expect(stopped).toContain("warden uninstall");
          expect(h.estate.stacks.has(STACK_NAMES.edge)).toBe(false);
          return;
        }
        expect(h.parameterViolations).toEqual([]);
        expect(a10.interrupted, a10.errors).toBe(true);
        const edge = h.estate.stacks.get(STACK_NAMES.edge);
        const output = createHash("sha256").update("signed signer fixture").digest();
        if (mode === "built") {
          const key = `code/${output.toString("hex")}`;
          const artifact = h.estate.deploymentArtifacts.get(key);
          assert(artifact);
          expect(edge?.parameters.SignerSignedKey).toBe(key);
          expect(edge?.parameters.SignerCodeVersion).toBe(artifact.version);
        } else {
          expect(edge?.parameters.SignerSignedKey).toMatch(/^signed\/wardensec-signer\/[0-9a-f]{64}\/[^/]+\.zip$/);
          expect(edge?.parameters.SignerCodeVersion).toBe("one");
        }
        expect(edge?.parameters.SignerCodeSha256).toBe(output.toString("base64"));
        const before = edge?.parameters.SignerSignedKey;
        const applied = await h.run(resumed);
        expect(h.parameterViolations).toEqual([]);
        expect(applied.code, applied.errors).toBe(0);
        const after = h.estate.stacks.get(STACK_NAMES.edge)?.parameters;
        expect(after?.SignerSignedKey).toBe(before);
        expect(after?.SignerCodeSha256).toBe(output.toString("base64"));
        expect(jobs()).toHaveLength(mode === "built" ? 4 : 1);
        expect(new Set(jobs().map(({ input }) => input.clientRequestToken)).size).toBe(1);
      } finally {
        h.restore();
      }
    },
  );

  it("keeps the approved InstallParams bytes when the administrator session file time advances", async () => {
    const render = async (renewal: number) => {
      const h = goAccount(false, false, undefined, "ecs", [], {
        dns: "route53-here",
        protected: true,
        wholeWalk: true,
      });
      try {
        const plan = await h.run({ tty: true });
        expect(plan.code, plan.errors).toBe(0);
        const sha = hashOf(plan.text);
        const value = String(Math.floor(h.now() / 1000));
        expect(plan.text).toMatch(new RegExp(`SilenceCountsFrom\\s+= ${value}`));
        expect(plan.text).toContain(`the approved install id ${INSTALL}`);
        expect((await h.run({ sha })).code).toBe(GO_RESUME_EXIT);
        const paused = await h.run({ sha, installer: true, approvedBootstrap: true, interruptBefore: "A06" });
        expect(paused.interrupted).toBe(true);
        h.setSourceTimeOffset(renewal);
        const applied = await h.run({ sha, installer: true, approvedBootstrap: true });
        expect(applied.code, applied.errors).toBe(0);
        expect(h.estate.stacks.get(STACK_NAMES.hub)?.parameters.SilenceCountsFrom).toBe(value);
        const pin = h.estate.stacks.get(STACK_NAMES.runtime)?.parameters.InstallParams;
        assert(pin);
        const { key } = z.object({ key: z.string() }).parse(JSON.parse(pin));
        const bytes = h.runtimeObjects.get(key);
        assert(bytes);
        return bytes.bytes;
      } finally {
        h.restore();
      }
    };
    expect(await render(-1000)).toEqual(await render(0));
    // Under load this took 49.7 s. It approves, stocks and resumes a whole walk across a session boundary.
  }, 150_000);

  it("migrates the legacy ECS applier during the administrator resume", async () => {
    const h = goAccount(false, false, undefined, "ecs", [], {
      dns: "route53-here",
      protected: true,
      wholeWalk: true,
    });
    try {
      const plan = await h.run({ tty: true });
      const sha = hashOf(plan.text);
      expect((await h.run({ sha })).code).toBe(GO_RESUME_EXIT);
      const app = h.estate.stacks.get("wardensec-applier");
      assert(app);
      delete app.parameters.Hosting;
      app.parameters.ApplierZipSha256 = "a".repeat(64);
      const resumed = await h.run({ sha });
      expect(resumed.code, resumed.errors).toBe(GO_RESUME_EXIT);
      expect(h.estate.stacks.get("wardensec-applier")?.parameters.Hosting).toBe("ecs");
      expect(h.estate.stacks.get(STACK_NAMES.gate)?.parameters.GateBootstrap).toBe("yes");
      const finished = await h.run({ sha, installer: true, approvedBootstrap: true });
      expect(finished.code, finished.errors).toBe(0);
      expect(h.estate.stacks.get(STACK_NAMES.gate)?.parameters.GateBootstrap).toBe("no");
    } finally {
      h.restore();
    }
  });

  it("refuses a different base stack identity on the approved resume", async () => {
    const h = goAccount(false, false, undefined, "ecs", [], { dns: "route53-here", protected: true, wholeWalk: true });
    try {
      const plan = await h.run({ tty: true });
      expect(plan.code, plan.errors).toBe(0);
      const sha = hashOf(plan.text);
      expect((await h.run({ sha })).code).toBe(GO_RESUME_EXIT);
      h.estate.stackUuids.set(STACK_NAMES.base, "00000000-0000-0000-0000-999999999999");
      const refused = await h.run({ sha, installer: true, approvedBootstrap: true });
      expect(refused.code).toBe(65);
      expect(refused.errors).toContain("The administrator base stack identity differs from the approved setup plan.");
      expect(h.appliedProtected).toEqual([]);
    } finally {
      h.restore();
    }
  });

  // Two live ECS installs: the session ended inside A02 after the base (and its VPC) existed, before A02's receipts; the resume
  // of the same approved plan must continue, and only a base that is not this approval's own progress forces a new plan.
  describe("resume after the session ends inside A02", () => {
    const sessionEndsInA02 = async () => {
      const h = goAccount(false, false, undefined, "ecs", [], {
        dns: "route53-here",
        protected: true,
        wholeWalk: true,
      });
      try {
        const plan = await h.run({ tty: true });
        expect(plan.code, plan.errors).toBe(0);
        const sha = hashOf(plan.text);
        const ended = await h.run({ sha, interruptOn: "ECS foundations for" });
        expect(ended.interrupted).toBe(true);
        expect(h.estate.stacks.get(STACK_NAMES.base)?.outputs.OwnVpcId).toMatch(/^vpc-/);
        expect(h.estate.stacks.has(STACK_NAMES.gate)).toBe(false);
        expect(h.journal()).toContain('"act_id":"A02","event":"approved"');
        expect(h.journal()).not.toContain('"status":"runtime-source"');
        return { h, sha };
      } catch (error) {
        h.restore();
        throw error;
      }
    };
    const approvals = (h: { journal: () => string }) =>
      h
        .journal()
        .split("\n")
        .filter((line) => line.includes('"act_id":"-","event":"approved"')).length;

    it("continues the same approved plan when the base and VPC are A02's own progress", async () => {
      const { h, sha } = await sessionEndsInA02();
      try {
        const resumed = await h.run({ sha });
        expect(resumed.errors).not.toContain("GO_PREFLIGHT_CHANGED");
        expect(resumed.code, resumed.errors).toBe(GO_RESUME_EXIT);
        expect(approvals(h)).toBe(1);
        expect(h.journal()).toContain('"status":"runtime-source"');
        const applied = await h.run({ sha, installer: true, approvedBootstrap: true, interruptBefore: "A06" });
        expect(applied.errors).not.toContain("GO_PREFLIGHT_CHANGED");
        expect(applied.interrupted).toBe(true);
      } finally {
        h.restore();
      }
    }, 60_000);

    it("still makes a new plan when the base carries another install's id", async () => {
      const { h, sha } = await sessionEndsInA02();
      try {
        const base = h.estate.stacks.get(STACK_NAMES.base);
        assert(base);
        // Another install's base under the same name: not this approval's progress.
        h.estate.stackUuids.set(STACK_NAMES.base, "00000000-0000-0000-0000-999999999999");
        base.parameters.InstallId = "zzzz2345";
        base.outputs.InstallId = "zzzz2345";
        const refused = await h.run({ sha });
        expect(refused.code).toBe(65);
        expect(refused.errors).toContain("GO_PREFLIGHT_CHANGED: Preflight changed (VPC_QUOTA).");
        expect(refused.errors).toContain("The administrator base stack identity differs from the approved setup plan.");
        expect(approvals(h)).toBe(1);
      } finally {
        h.restore();
      }
    });
  });

  it("checks a derived Gate input against the base before recording an existing foundation", async () => {
    const h = goAccount(false, false, undefined, "ecs", [], { dns: "route53-here", protected: true, wholeWalk: true });
    try {
      const show = await h.run({ step: "show", act: "A02" });
      const bootstrapSha = /--plan-sha ([0-9a-f]{64})/.exec(show.text)?.[1];
      assert(bootstrapSha);
      expect((await h.run({ step: "do", act: "A02", sha: bootstrapSha })).code).toBe(0);
      const plan = await h.run({ tty: true });
      expect(plan.code, plan.errors).toBe(0);
      const gate = h.estate.stacks.get(STACK_NAMES.gate);
      assert(gate);
      gate.parameters.EdgeClientId = "differentclient123";
      const refused = await h.run({ sha: hashOf(plan.text), installer: true, approvedBootstrap: true });
      expect(refused.code).toBe(1);
      expect(refused.errors).toContain("wardensec-gate: EdgeClientId does not match wardensec-base EdgeClientId");
      expect(h.journal()).not.toContain('"status":"runtime-source"');
      expect(h.appliedProtected).toEqual([]);
    } finally {
      h.restore();
    }
  });

  it.each(["S3PrefixListId", "InstallerMfaWindow", "ZoneB"] as const)(
    "refuses a changed %s after display and before a protected submission or foundation receipt",
    async (parameter) => {
      const h = goAccount(false, false, undefined, "ecs", [], {
        dns: "route53-here",
        protected: true,
        wholeWalk: true,
      });
      try {
        const show = await h.run({ step: "show", act: "A02" });
        const bootstrapSha = /--plan-sha ([0-9a-f]{64})/.exec(show.text)?.[1];
        assert(bootstrapSha);
        expect((await h.run({ step: "do", act: "A02", sha: bootstrapSha })).code).toBe(0);
        const plan = await h.run({ tty: true });
        expect(plan.code, plan.errors).toBe(0);
        expect(plan.text).toContain("Regional S3 prefix list: pl-6ea54007.");
        expect(plan.text).toContain("ECS availability zones (A, B): euc1-az1, euc1-az2.");
        expect(plan.text).toContain("Install sign-in window: 15 minutes.");
        const gate = h.estate.stacks.get(STACK_NAMES.gate);
        const base = h.estate.stacks.get(STACK_NAMES.base);
        assert(gate && base);
        if (parameter === "S3PrefixListId") gate.parameters.S3PrefixListId = "pl-6ea54008";
        if (parameter === "InstallerMfaWindow") base.parameters.InstallerMfaWindow = "901";
        if (parameter === "ZoneB") h.useSubnetZones("euc1-az1", "euc1-az3");
        const submissions = () =>
          [...h.estate.aws.calls, ...h.approvedSource.calls].filter(({ action }) => action === "CreateChangeSet")
            .length;
        const before = submissions();
        const refused = await h.run({ sha: hashOf(plan.text), installer: true, approvedBootstrap: true });
        expect(refused.code).toBe(65);
        expect(refused.errors).toContain(`could not verify the approved ${parameter}`);
        expect(refused.errors).toContain("Run warden setup go again.");
        expect(submissions()).toBe(before);
        expect(h.journal()).not.toContain('"status":"runtime-source"');
      } finally {
        h.restore();
      }
    },
  );

  it("keeps the approved ordered zones when another available zone appears after A03", async () => {
    const h = goAccount(false, false, undefined, "ecs", [], { dns: "route53-here", protected: true, wholeWalk: true });
    try {
      h.useSubnetZones("euc1-az2", "euc1-az3");
      const plan = await h.run({ tty: true });
      expect(plan.code, plan.errors).toBe(0);
      expect(plan.text).toContain("ECS availability zones (A, B): euc1-az2, euc1-az3.");
      const sha = hashOf(plan.text);
      expect((await h.run({ sha })).code).toBe(GO_RESUME_EXIT);
      const paused = await h.run({ sha, installer: true, approvedBootstrap: true, interruptBefore: "A05e" });
      expect(paused.interrupted).toBe(true);
      h.useSubnetZones("euc1-az1", "euc1-az2", "euc1-az3");
      const resumed = await h.run({ sha, installer: true, approvedBootstrap: true });
      expect(resumed.code, resumed.errors).toBe(0);
      expect(h.estate.stacks.get(STACK_NAMES.runtime)?.parameters).toMatchObject({
        ZoneA: "euc1-az2",
        ZoneB: "euc1-az3",
      });
    } finally {
      h.restore();
    }
    // Under load this took 20.5 s. It completes the approved walk after changing the available zones.
  }, 65_000);

  it("rechecks the approved zones immediately before the A05e receipt and change set", async () => {
    const h = goAccount(false, false, undefined, "ecs", [], { dns: "route53-here", protected: true, wholeWalk: true });
    try {
      const plan = await h.run({ tty: true });
      expect(plan.code, plan.errors).toBe(0);
      const sha = hashOf(plan.text);
      expect((await h.run({ sha })).code).toBe(GO_RESUME_EXIT);
      const paused = await h.run({ sha, installer: true, approvedBootstrap: true, interruptBefore: "A05e" });
      expect(paused.interrupted).toBe(true);
      h.afterNetworkTemplateRead(() => h.useSubnetZones("euc1-az1", "euc1-az3"));
      const refused = await h.run({ sha, installer: true, approvedBootstrap: true });
      expect(refused.code).toBe(65);
      expect(refused.errors).toContain("could not verify the approved ZoneB");
      expect(
        h.estate.aws.calls.filter(
          ({ action, input }) => action === "CreateChangeSet" && requestedStackName(input) === STACK_NAMES.runtime,
        ),
      ).toEqual([]);
      expect(h.journal()).not.toMatch(/"act_id":"A05e","event":"approved".*"status":"runtime-source"/);
    } finally {
      h.restore();
    }
    // Under load this took 11.6 s. It advances the approved walk to A05e and resumes it against changed zones.
  }, 35_000);

  it.each([
    { point: "installer", stack: STACK_NAMES.gate, parameter: "S3PrefixListId", value: "pl-6ea54008" },
    { point: "publisher", stack: STACK_NAMES.gate, parameter: "S3PrefixListId", value: "pl-6ea54008" },
    { point: "publisher", stack: STACK_NAMES.runtime, parameter: "ZoneB", value: "euc1-az3" },
  ])(
    "publishes zero A11e objects when $parameter changes after the $point template read",
    async ({ point, stack, parameter, value }) => {
      const h = goAccount(false, false, undefined, "ecs", [], {
        dns: "route53-here",
        protected: true,
        wholeWalk: true,
      });
      try {
        const plan = await h.run({ tty: true });
        expect(plan.code, plan.errors).toBe(0);
        const sha = hashOf(plan.text);
        expect((await h.run({ sha })).code).toBe(GO_RESUME_EXIT);
        const paused = await h.run({ sha, installer: true, approvedBootstrap: true, interruptBefore: "A11e" });
        expect(paused.interrupted).toBe(true);
        expect(h.runtimeObjects.size).toBe(0);
        const changed = h.estate.stacks.get(stack);
        assert(changed);
        const afterRead = point === "publisher" ? h.afterPublisherTemplateRead : h.afterNetworkTemplateRead;
        afterRead(() => {
          changed.parameters[parameter] = value;
        });
        const refused = await h.run({ sha, installer: true, approvedBootstrap: true });
        expect(refused.code).toBe(65);
        expect(refused.errors).toContain(parameter);
        expect(changed.parameters[parameter]).toBe(value);
        expect(h.runtimeObjects.size).toBe(0);
        expect(
          h.estate.aws.calls.some(
            ({ action, input }) =>
              action === "CreateChangeSet" &&
              requestedStackName(input) === STACK_NAMES.runtime &&
              input.ChangeSetType === "UPDATE",
          ),
        ).toBe(false);
      } finally {
        h.restore();
      }
    },
    60_000,
  );
  it.each([
    { quota: 1000, fault: undefined },
    { quota: 10, fault: undefined },
    { quota: 1000, fault: "denied" },
    { quota: 1000, fault: "different reservation" },
    { quota: 1000, fault: "unrelated reservation" },
    { quota: 10, fault: "explicit zero" },
  ] as const)(
    "resumes the approved A02 pager checkpoint at quota $quota with $fault",
    async ({ quota, fault }) => {
      const h = goAccount(false, false, undefined, "ecs", [], {
        dns: "route53-here",
        protected: true,
        wholeWalk: true,
        lambdaQuota: quota,
      });
      const original = "ab".repeat(12);
      const resumed = "cd".repeat(12);
      const expires = new Date(h.now() + 3_600_000).toISOString();
      const calls = () => h.admin.calls.filter(({ action }) => action === "GetFunctionConcurrency");
      try {
        expect(h.estate.stacks.size).toBe(0);
        h.useVpcs(4);
        h.useEips(4);
        const approved = await h.run({ tty: true, view: "compact", approve: true, runId: `${original}:plan`, expires });
        expect(approved.code, approved.errors).toBe(74);
        const [sha] = readFileSync(join(h.root, `go-${original}.sha`), "utf8").split(" ");
        assert(sha);
        h.mismatchConfirmation("wardensec-pager");
        const stopped = await h.run({ sha, runId: `${original}:0`, expires });
        expect(stopped.code, stopped.errors).toBe(65);
        // The mismatch stop is the run's own stop card now (stderr), printed once.
        expect(`${stopped.text}${stopped.errors}`.match(/ALERTS_UNCONFIRMED/g)).toHaveLength(1);
        expect(h.estate.applierConcurrency()).toBe(quota === 10 ? 0 : 2);
        expect(h.estate.stacks.size).toBe(7);
        expect(calls()).toEqual([]);
        h.mismatchConfirmation(null);
        if (fault === "denied") h.readApplierAs("denied");
        if (fault === "different reservation") h.readApplierAs(2);
        if (fault === "explicit zero") h.readApplierAs(0);
        if (fault === "unrelated reservation") h.reserveOtherConcurrency(1);
        const continued = await h.run({ sha, runId: `${resumed}:plan`, expires });
        expect(continued.code, continued.errors).toBe(74);
        expect(calls()).toEqual([]);
        const authorized = await h.run({ sha, runId: `${resumed}:0`, expires });
        expect(calls().map(({ input }) => input)).toEqual([
          { FunctionName: `arn:aws:lambda:eu-central-1:${ACCOUNT}:function:wardensec-applier` },
          { FunctionName: `arn:aws:lambda:eu-central-1:${ACCOUNT}:function:wardensec-applier-fuse` },
        ]);
        if (fault && fault !== "unrelated reservation") {
          expect(authorized.code).toBe(65);
          expect(authorized.errors).toContain("GO_PREFLIGHT_CHANGED: Preflight changed (LAMBDA_CONCURRENCY).");
          if (fault === "denied")
            expect(authorized.errors).toContain(
              "The administrator needs lambda:GetFunctionConcurrency on wardensec-applier and wardensec-applier-fuse before setup can resume.",
            );
          if (fault === "different reservation")
            expect(authorized.errors).toContain(
              "Setup could not verify the applier’s approved Lambda concurrency reservation.",
            );
          expect(authorized.errors).toMatch(pinned("setup go"));
          expect(h.appliedProtected).toEqual([]);
          return;
        }
        expect(authorized.code, authorized.errors).toBe(GO_RESUME_EXIT);
        const after = await h.run({ sha, runId: `${resumed}:0`, expires, installer: true, approvedBootstrap: true });
        expect(after.code, after.errors).toBe(0);
        expect(after.asked).toEqual([]);
        expect(h.installer.calls.filter(({ action }) => action === "GetFunctionConcurrency")).toEqual([]);
        expect(calls()).toHaveLength(2);
      } finally {
        h.restore();
      }
    },
    60_000,
  );
  it("shows the rollback next step in default compact setup after A05e fails", async () => {
    const h = goAccount(false, false, undefined, "ecs", [], { dns: "route53-here", protected: true, wholeWalk: true });
    try {
      const plan = await h.run({ tty: true });
      expect(plan.code, plan.errors).toBe(0);
      const sha = hashOf(plan.text);
      expect((await h.run({ sha })).code).toBe(GO_RESUME_EXIT);
      const stopped = await h.run({
        sha,
        installer: true,
        approvedBootstrap: true,
        tty: true,
        view: "compact",
        failNetworkRollback: true,
      });
      expect(stopped.code).toBe(1);
      const terminal = (stopped.text + stopped.errors).replace(/\s+/g, " ");
      expect(terminal).toContain("CloudFormation rollback did not finish (ROLLBACK_FAILED).");
      expect(terminal).toContain(
        `Open Events for ${h.estate.stackIdOf(STACK_NAMES.runtime)} in CloudFormation to see why rollback failed.`,
      );
      expect(h.appliedProtected.map(([step]) => step)).toEqual(["a05e"]);
      expect(h.estate.aws.calls.some(({ action }) => action === "DeleteStack")).toBe(false);
    } finally {
      h.restore();
    }
  });

  it("checks all 46 captured A05e rows and the three expected worker additions before executing", async () => {
    const h = goAccount(false, false, undefined, "ecs", [], { dns: "route53-here", protected: true, wholeWalk: true });
    try {
      const plan = await h.run({ tty: true });
      expect(plan.code, plan.errors).toBe(0);
      const sha = hashOf(plan.text);
      expect((await h.run({ sha })).code).toBe(GO_RESUME_EXIT);
      expect(h.estate.stacks.has(STACK_NAMES.hub)).toBe(false);
      for (const [stack, role] of [
        [STACK_NAMES.gate, "GateRole"],
        ["wardensec-applier", "ApplierRole"],
      ] as const) {
        const template = h.estate.stacks.get(stack)?.template;
        assert(template, stack);
        const { Resources: resources } = z
          .object({ Resources: z.record(z.string(), z.unknown()) })
          .parse(parseTemplate(template));
        expect(resources[role]).toMatchObject({ Type: "AWS::IAM::Role" });
      }
      const applied = await h.run({ sha, installer: true, approvedBootstrap: true, replayNetworkPage: "captured" });
      expect(applied.code, applied.errors).toBe(0);
      expect(h.networkPageReads()).toBe(1);
      expect(applied.text).toContain("wardensec-ecs: 49 AWS changes");
      expect(h.appliedProtected.filter(([step]) => step === "a05e")).toHaveLength(1);
      for (const step of ["a05e", "a06"]) {
        expect(h.appliedProtected.find(([id]) => id === step)?.[1].RoleARN).toMatch(/:role\/Wardensec-Deploy$/);
      }
    } finally {
      h.restore();
    }
    // Under load this took 22.4 s. It stocks the release and compares the full A05e response before completing the walk.
  }, 70_000);

  it("names the unrepresentable AppRoutes row and discards A05e before execution", async () => {
    const h = goAccount(false, false, undefined, "ecs", [], { dns: "route53-here", protected: true, wholeWalk: true });
    try {
      const plan = await h.run({ tty: true });
      expect(plan.code, plan.errors).toBe(0);
      const sha = hashOf(plan.text);
      expect((await h.run({ sha })).code).toBe(GO_RESUME_EXIT);
      const refused = await h.run({
        sha,
        installer: true,
        approvedBootstrap: true,
        replayNetworkPage: "unrepresentable",
      });
      expect(refused.code).toBe(1);
      const output = refused.errors + refused.text;
      expect(output).toContain(
        "A05e stopped. Warden could not verify the AWS change list row for AppRoutes. Nothing was executed.",
      );
      expect(output).not.toContain("you stopped there");
      expect(h.networkPageReads()).toBe(1);
      expect(h.appliedProtected).toEqual([]);
      const deleted = h.estate.aws.calls.filter(
        ({ action, input }) => action === "DeleteChangeSet" && String(input.ChangeSetName).includes("/wardensec-a05e-"),
      );
      expect(deleted).toHaveLength(1);
      const created = h.estate.aws.calls.filter(
        ({ action, input }) =>
          action === "CreateChangeSet" && String(input.ChangeSetName).startsWith("wardensec-a05e-"),
      );
      expect(created).toHaveLength(1);
      const records = verifyJournal(h.journal()).lines.filter(({ act_id }) => act_id === "A05e");
      expect(records.filter(({ event }) => event === "submitted")).toEqual([
        expect.objectContaining({
          status: "CREATE",
          stack_id: expect.stringMatching(/:stack\/wardensec-ecs\//),
          change_set_id: deleted[0]?.input.ChangeSetName,
          plan_sha256: expect.stringMatching(/^[0-9a-f]{64}$/),
          client_token: created[0]?.input.ClientToken,
        }),
      ]);
      expect(records.some(({ event }) => event === "executed")).toBe(false);
    } finally {
      h.restore();
    }
  });

  registerProtectedRegistryJourneys("through-a08", goAccount, requestedStackName);
});
