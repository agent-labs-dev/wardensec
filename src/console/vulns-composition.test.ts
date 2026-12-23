import { Readable } from "node:stream";
import {
  GetObjectCommand,
  type GetObjectCommandInput,
  type GetObjectCommandOutput,
  HeadObjectCommand,
  ListObjectsV2Command,
  PutObjectCommand,
  type PutObjectCommandInput,
  S3Client,
} from "@aws-sdk/client-s3";
import { mockClient } from "aws-sdk-client-mock";
import { describe, expect, it } from "vitest";
import { bucket as feedBucket } from "../advisories/__fixtures__/bucket.js";
import { advisory } from "../advisories/__fixtures__/feed.js";
import { identityOf, type RecordLine } from "../advisories/format.js";
import type { CommandContext } from "../cli/types.js";
import { createObsLogger } from "../log.js";
import {
  Allowlists,
  ConsoleConfig,
  type LoadedConfig,
  PolicyFile,
  SOLO_APPROVALS,
  WardenConfig,
} from "../model/config.js";
import { stateKeys } from "../model/manifest.js";
import { T0 } from "../run/__fixtures__/estate.js";
import { runDays } from "../run/__fixtures__/run-days.js";
import { prepareConsole } from "./command.js";
import { consoleBlock, EDGE_REGION } from "./pages/__fixtures__/console.js";
import { advisoryBody } from "./pages/vuln-advisory.js";
import { whereBody } from "./pages/vuln-inventory.js";
import { isHandle } from "./pages/vuln-links.js";
import { resourceBody } from "./pages/vuln-resource.js";
import { vulnsBody } from "./pages/vulns.js";
import { screenText } from "./words/plain.js";

// on the console's production composition: the scanner's real run writes its view, inventory and open matches over the
// offline estate; prepareConsole, as `warden console` builds it, reads them back through the state bucket.

const at = (ms: number) => new Date(ms).toISOString().replace(/\.\d{3}Z$/, "Z");
const line = (
  target: Record<string, string>,
  id: string,
  fixed: string,
  source: "osv" | "aws_bulletin",
): RecordLine => ({
  identity: identityOf(target as never),
  advisory: advisory({
    id,
    affects: [{ target: target as never, ranges: [{ introduced: "0", fixed }], fixed_sources: [source] }],
    source,
  }),
});
const FEED = () =>
  feedBucket({
    shards: {
      "osv-aws": [line({ aws_engine: "rds/postgres" }, "CVE-2026-1001", "99.0", "aws_bulletin")],
      "osv-npm": [line({ purl: "pkg:npm/left-pad" }, "CVE-2026-2002", "1.3.1", "osv")],
    },
    issued: at(T0 - 600_000),
  });

function loaded(): LoadedConfig {
  const config = WardenConfig.parse({
    state: { bucket: "wardensec-state-123456789012-abcdefgh" },
    admission: { managers: ["system:serviceaccount:gitops:application-controller"] },
  });
  return {
    config: { ...config, console: ConsoleConfig.parse(consoleBlock("alb-cognito")) },
    policy: PolicyFile.parse({}),
    allowlists: Allowlists.parse({}),
    suppressions: [],
    invalid_suppressions: [],
    operators: { viewers: [], operators: [], admins: [], approvals: { ...SOLO_APPROVALS } },
    hashes: { config_hash: "0".repeat(64), suppressions_hash: "0".repeat(64), allowlists_hash: "0".repeat(64) },
    warnings: [],
  };
}

// The console's bucket: the objects the run wrote, keyed as S3 holds them.
function consoleBucket(objects: Map<string, Uint8Array>) {
  const err = (name: string, status: number) =>
    Object.assign(new Error(name), { name, $metadata: { httpStatusCode: status } });
  const mock = mockClient(S3Client);
  mock.on(GetObjectCommand).callsFake((input: GetObjectCommandInput) => {
    const bytes = objects.get(input.Key ?? "");
    if (bytes === undefined) throw err("NoSuchKey", 404);
    return {
      Body: Object.assign(Readable.from([Buffer.from(bytes)]), {
        transformToByteArray: () => Promise.resolve(bytes),
        transformToString: () => Promise.resolve(Buffer.from(bytes).toString("utf8")),
      }),
      ContentLength: bytes.byteLength,
      ETag: '"etag"',
    } as unknown as GetObjectCommandOutput;
  });
  mock.on(HeadObjectCommand).callsFake((input: { Key?: string }) => {
    if (!objects.has(input.Key ?? "")) throw err("NotFound", 404);
    return { ETag: '"etag"' };
  });
  mock.on(ListObjectsV2Command).callsFake((input: { Prefix?: string }) => ({
    Contents: [...objects.keys()].filter((k) => k.startsWith(input.Prefix ?? "")).map((Key) => ({ Key })),
    IsTruncated: false,
  }));
  mock.on(PutObjectCommand).callsFake((input: PutObjectCommandInput) => {
    objects.set(input.Key ?? "", new Uint8Array(input.Body as Uint8Array));
    return { ETag: '"etag"' };
  });
  return mock;
}

const ctx = (): CommandContext => ({
  command: { name: "console" },
  log: createObsLogger({ level: "silent" }),
  config: loaded(),
  env: { AWS_REGION: EDGE_REGION },
});

async function written(): Promise<{ objects: Map<string, Uint8Array>; run: string; instance: string }> {
  const { out, bucket, instance } = await runDays(FEED, undefined, 1, {
    scenario: { vulnNpm: { name: "left-pad", version: "1.3.0" } },
  });
  const objects = new Map<string, Uint8Array>();
  for (const [k, v] of bucket.objects) objects.set(k, new Uint8Array(v as Uint8Array));
  return { objects, run: out[0]?.run_id ?? "", instance };
}

describe("the console reads the run's vulnerabilities", () => {
  it("builds the page from the run's persisted view: units, the What runs rows, and the page draws them", async () => {
    const { objects } = await written();
    const mock = consoleBucket(objects);
    try {
      const { deps } = await prepareConsole(ctx(), undefined, { checkAdvisories: () => Promise.resolve(true) });
      expect(deps.vulns).toBeDefined();
      const model = await deps.vulns?.();
      if (model == null) throw new Error("a model");
      const advisories = [...model.units.flatMap((u) => u.matches), ...model.long_tail].map((m) => m.advisory);
      expect(advisories).toContain("CVE-2026-2002");
      expect(advisories).toContain("CVE-2026-1001");
      // What it read: Inspector and the platforms, as many resources as the inventory holds.
      expect(model.read.n).toBeGreaterThanOrEqual(2);
      expect(model.knowledge.as_of_ms).not.toBeNull();
      const html = vulnsBody(
        { kind: "model", model },
        {
          now_ms: T0,
          filters: { band: null, exploited: null, kind: null, q: null } as never,
          unit: null,
          keeper: false,
        },
      );
      expect(html).toContain("CVE-2026-2002");
      // Check now is wired, and Install › Version says not checked when the run could not read its release's list.
      expect(await deps.checkAdvisories?.()).toBe(true);
      expect(await deps.selfVulns?.()).toBeNull();
    } finally {
      mock.restore();
    }
  }, 120_000);

  it("the advisory, resource and Where-do-we-run pages read the same run", async () => {
    const { objects } = await written();
    const mock = consoleBucket(objects);
    try {
      const { deps } = await prepareConsole(ctx(), undefined, { checkAdvisories: () => Promise.resolve(true) });
      const detail = deps.vulnDetail;
      if (detail === undefined) throw new Error("vulnDetail is wired");
      // The advisory: the run's matches, honestly labelled as matches only.
      const adv = await detail.advisory("CVE-2026-2002");
      if (adv === null) throw new Error("the run matched CVE-2026-2002");
      expect(adv.answers.state).toBe("matches_only");
      const hit = adv.answers.state === "matches_only" ? adv.answers.affected : [];
      expect(hit.length).toBeGreaterThan(0);
      expect(adv.fixed.map((f) => f.version)).toContain("1.3.1");
      const page = screenText(advisoryBody({ kind: "model", model: adv }, adv.id));
      expect(page).toContain("it has not worked out the other three answers");
      expect(page).toContain("Not affected: not worked out here");
      expect(await detail.advisory("CVE-2030-0001")).toBeNull();
      // The resource it names, by the handle the run kept.
      const handle = hit[0]?.handle ?? "";
      expect(isHandle(handle)).toBe(true);
      const resource = await detail.resource(handle);
      if (resource === null) throw new Error("the resource page reads the same run");
      expect(resource.matches.map((m) => m.advisory)).toContain("CVE-2026-2002");
      expect(resource.history.map((h) => h.advisory)).toContain("CVE-2026-2002");
      expect(screenText(resourceBody({ kind: "model", model: resource }, handle, T0))).toContain("CVE-2026-2002");
      expect(await detail.resource("e/ZZZZZZZZZZZZ")).toBeNull();
      // Where do we run left-pad: from the inventory's own identities.
      const products = await detail.products();
      const pick = products?.find((p) => p.label === "left-pad");
      if (pick === undefined) throw new Error("the inventory holds left-pad");
      const where = await detail.where(pick.key);
      expect(where?.rows.length).toBeGreaterThan(0);
      expect(where?.rows[0]?.version).toBe("1.3.0");
      expect(screenText(whereBody({ kind: "products", products: products ?? [], answer: where }, pick.key))).toContain(
        "1 running image, function or machine reports this product",
      );
      expect(await detail.where(`p-${"0".repeat(32)}`)).toBeNull();
    } finally {
      mock.restore();
    }
  }, 120_000);

  it("keeps a missing run view unread and treats an unwritten fetch status as absent", async () => {
    const { objects, run, instance } = await written();
    objects.delete(stateKeys.vulnsView(instance, run as never));
    const mock = consoleBucket(objects);
    try {
      const { deps } = await prepareConsole(ctx(), undefined, { checkAdvisories: () => Promise.resolve(true) });
      await expect(deps.vulns?.()).rejects.toThrow();
      await expect(deps.vulnDetail?.advisory("CVE-2026-2002")).rejects.toThrow();
      await expect(deps.advisoryStatus?.()).resolves.toBeNull();
      // The fetch function's status, once written, is read: its last success and the delegation the scanner verified.
      objects.set(
        "status/fetch",
        new TextEncoder().encode(
          JSON.stringify({
            v: 1,
            mode: "live",
            last_success: "2026-10-22T12:00:00Z",
            failing_since: null,
            failed: [],
            last_error: null,
          }),
        ),
      );
      const status = await deps.advisoryStatus?.();
      expect(status?.last_fetch_ms).toBe(Date.parse("2026-10-22T12:00:00Z"));
      expect(status?.source).toBe("wardensec_ai");
      expect(status?.delegation_until_ms).not.toBeNull();
    } finally {
      mock.restore();
    }
  }, 120_000);

  it("an install whose first run has not happened draws the first-run page", async () => {
    const mock = consoleBucket(new Map());
    try {
      const { deps } = await prepareConsole(ctx(), undefined, { checkAdvisories: () => Promise.resolve(true) });
      expect(await deps.vulns?.()).toBeNull();
      expect(await deps.vulnDetail?.advisory("CVE-2026-2002")).toBeNull();
      expect(await deps.vulnDetail?.products()).toBeNull();
      expect(await deps.selfVulns?.()).toBeNull();
    } finally {
      mock.restore();
    }
  });
});
