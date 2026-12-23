import { describe, expect, it } from "vitest";
import { CollectorReceipt, type EvidenceRecord } from "../../model/index.js";
import { keyedHasher, seededRng } from "../../normalise/__fixtures__/ctx.js";
import { normaliseEvidence } from "../../normalise/evidence.js";
import { newGlobRegistries } from "../../normalise/globs.js";
import { HandleTable } from "../../normalise/handles.js";
import { ScopeJoin } from "../../run/pages.js";
import { ACCOUNT, accessDenied, HOME_REGION, makeCtx, throttled } from "./__fixtures__/context.js";
import {
  AI_SURFACE_APIS,
  type AiSurfaceReads,
  aiSurfaceReadsFrom,
  classifyAiTooling,
  classifyCodingAgent,
  collectAiSurface,
  TOOLING_CLASSES,
} from "./ai-surface.js";
import type { RawPage } from "./types.js";

// The AI and agent surface collector: Lambda function URLs of functions whose name says they serve model tooling, an
// agent builder or an MCP server, with the URL's auth type. One receipt, a closed projection on every page, and the
// classifiers the V-034 rule shares.

const R = HOME_REGION;
const KEYED = keyedHasher();
const SECRET = "planted-environment-value-must-not-leave";
const arn = (name: string, qualifier?: string) =>
  `arn:aws:lambda:${R}:${ACCOUNT}:function:${name}${qualifier === undefined ? "" : `:${qualifier}`}`;

type Answer = unknown | Error;
interface Fake {
  pages: Answer[]; // ListFunctions pages, in order
  urls: Record<string, Answer>; // by function name
  calls: string[];
}

function reads(f: Fake): AiSurfaceReads {
  return {
    listFunctions: (marker) => {
      const i = marker === undefined ? 0 : Number(marker);
      f.calls.push(`list:${i}`);
      const a = f.pages[i];
      return a instanceof Error ? Promise.reject(a) : Promise.resolve(a);
    },
    listUrlConfigs: (name) => {
      f.calls.push(`url:${name}`);
      const a = f.urls[name] ?? { FunctionUrlConfigs: [] };
      return a instanceof Error ? Promise.reject(a) : Promise.resolve(a);
    },
  };
}

const fn = (name: string, extra: Record<string, unknown> = {}) => ({
  FunctionName: name,
  FunctionArn: arn(name),
  PackageType: "Zip",
  Runtime: "python3.13",
  Environment: { Variables: { TOKEN: SECRET } },
  Description: SECRET,
  ...extra,
});
const url = (name: string, auth: string, origins: string[] = []) => ({
  FunctionUrlConfigs: [
    {
      FunctionArn: arn(name),
      FunctionUrl: `https://${SECRET}.lambda-url.${R}.on.aws/`,
      AuthType: auth,
      Cors: { AllowOrigins: origins, AllowHeaders: [SECRET] },
      CreationTime: "2026-10-01T00:00:00.000Z",
    },
  ],
});

function estate(over: Partial<Fake> = {}): Fake {
  return {
    pages: [
      {
        Functions: [fn("mcp-server-tools"), fn("billing-cron"), fn("ollama-gateway"), fn("flowise-prod")],
      },
    ],
    urls: {
      "mcp-server-tools": url("mcp-server-tools", "NONE", ["*"]),
      "ollama-gateway": url("ollama-gateway", "AWS_IAM", ["https://app.example.com"]),
    },
    calls: [],
    ...over,
  };
}

async function run(f: Fake, budget?: { max: number }) {
  const t = makeCtx({ region: R });
  if (budget !== undefined) (t.ctx.budget.api_calls as { used: number }).used = t.ctx.budget.api_calls.max - budget.max;
  const r = await collectAiSurface(t.ctx, { clients: { aiSurface: () => reads(f) } }, t.sink);
  return { ...t, r };
}

function evidenceOf(pages: readonly RawPage[]): EvidenceRecord[] {
  const globs = newGlobRegistries();
  const handles = new HandleTable({ rng: seededRng(7) });
  const join = new ScopeJoin("ai-surface");
  const items = pages.flatMap((p) => join.absorb(p));
  items.push(...join.finish());
  expect(join.unmapped).toEqual({});
  return items.map((it) => {
    const r = normaliseEvidence(it.kind, it.raw, {
      run_id: "01J00000000000000000000000" as never,
      account: ACCOUNT,
      region: R,
      observed_at: it.observed_at,
      source: it.source,
      keyed: KEYED,
      handles,
      globs,
    });
    if (!r.ok) throw new Error(`${it.kind}: ${r.reason} ${r.detail}`);
    return r.record;
  });
}

describe("classifiers", () => {
  it("classifies image references and function names by whole name parts into a closed set", () => {
    const cases: [string, string | undefined][] = [
      ["ollama/ollama:latest", "model-server"],
      ["docker.io/vllm/vllm-openai:v0.6.0", "model-server"],
      [`ghcr.io/berriai/litellm@sha256:${"a".repeat(64)}`, "model-server"],
      ["ghcr.io/huggingface/text-generation-inference:2.0", "model-server"],
      ["ghcr.io/modelcontextprotocol/servers/fetch", "mcp-server"],
      ["registry.example.com:5000/team/mcp-server-github:1", "mcp-server"],
      ["langflowai/langflow", "agent-builder"],
      ["flowiseai/flowise", "agent-builder"],
      ["n8nio/n8n", "agent-builder"],
      ["ghcr.io/open-webui/open-webui:main", "agent-ui"],
      ["jupyter/base-notebook", "notebook"],
      ["ghcr.io/mlflow/mlflow", "ml-platform"],
      ["nginx:1.27", undefined],
      ["postgres", undefined],
      // A part must match whole: these merely contain a marker.
      ["acme/mcpd-proxy", undefined],
      ["acme/pollamacare", undefined],
      ["", undefined],
    ];
    for (const [ref, want] of cases) expect([ref, classifyAiTooling(ref)]).toEqual([ref, want]);
    for (const [, want] of cases) if (want !== undefined) expect(TOOLING_CLASSES).toContain(want);
  });

  it("is case-blind, and never answers outside the closed set for hostile text", () => {
    expect(classifyAiTooling("Ollama-Prod")).toBe("model-server");
    expect(classifyAiTooling(`ollama${"x".repeat(5000)}`)).toBeUndefined();
    expect(classifyAiTooling(`${"a-".repeat(2000)}ollama`)).toBeUndefined();
    expect(classifyAiTooling("ollama\u0000\n\"'`$(x)")).toBe("model-server");
  });

  it("names coding-agent identities by whole name parts", () => {
    for (const n of [
      "claude-code-ci",
      "codex",
      "Cursor_Agent",
      "devin-prod",
      "aider-bot",
      "windsurf",
      "open-hands-runner",
    ])
      expect([n, classifyCodingAgent(n)]).toEqual([n, true]);
    for (const n of ["cursorless", "claudette", "deployer", "copilotage", ""])
      expect([n, classifyCodingAgent(n)]).toEqual([n, false]);
  });
});

describe("ai-surface collector", () => {
  it("refuses the global scope and a scope with no client", async () => {
    const g = makeCtx();
    await expect(collectAiSurface(g.ctx, { clients: { aiSurface: () => reads(estate()) } }, g.sink)).rejects.toThrow(
      /per region/,
    );
    const t = makeCtx({ region: R });
    await expect(collectAiSurface(t.ctx, { clients: { aiSurface: () => null } }, t.sink)).rejects.toThrow(RangeError);
  });

  it("lists the functions, reads URLs only for the ones classified, and leaves one OK receipt", async () => {
    const f = estate();
    const { r, pages } = await run(f);
    expect(CollectorReceipt.parse(r.receipt)).toEqual(r.receipt);
    expect(r.receipt).toMatchObject({
      collector: "ai-surface",
      account: ACCOUNT,
      region: R,
      status: "OK",
      errors: [],
      expected_actions_denied: [],
    });
    expect(f.calls).toEqual(["list:0", "url:flowise-prod", "url:mcp-server-tools", "url:ollama-gateway"]);
    expect(r.counts).toEqual({ functions: 4, classified: 3, url_reads: 3, endpoints: 2, cut: 0 });
    expect(pages.map((p) => p.source.api)).toEqual(Array(3).fill(AI_SURFACE_APIS.urls));
    for (const p of pages) expect(p.collector).toBe("ai-surface");
  });

  it("puts a closed projection on every page: no URL, environment, description, header or origin text", async () => {
    const { pages } = await run(estate());
    const all = JSON.stringify(pages);
    expect(all).not.toContain(SECRET);
    expect(all).not.toContain("lambda-url");
    expect(all).not.toContain("app.example.com");
    const mcp = pages.find((p) => JSON.stringify(p.body).includes("mcp-server-tools"));
    expect(mcp?.body).toEqual({
      Tooling: "mcp-server",
      Endpoints: [{ FunctionArn: arn("mcp-server-tools"), AuthType: "NONE", CorsOpen: true }],
    });
  });

  it("classifies neutral function names by handler or layer without retaining either value", async () => {
    const f = estate({
      pages: [
        {
          Functions: [
            fn("api-handler", { Handler: "mcp.worker.entry" }),
            fn("web", { Layers: [{ Arn: "arn:aws:lambda:us-east-1:111122223333:layer:ollama-runtime:1" }] }),
          ],
        },
      ],
      urls: { "api-handler": url("api-handler", "NONE"), web: url("web", "NONE") },
    });
    const { pages } = await run(f);
    expect(
      evidenceOf(pages)
        .map((r) => r.material.Tooling)
        .sort(),
    ).toEqual(["mcp-server", "model-server"]);
    expect(JSON.stringify(pages)).not.toMatch(/mcp\.worker|ollama-runtime/);
  });

  it("a classified function with no URL leaves a page that says so, and no endpoint", async () => {
    const { pages } = await run(estate());
    const flowise = pages.find((p) => (p.body as { Tooling?: string }).Tooling === "agent-builder");
    expect(flowise?.body).toEqual({ Tooling: "agent-builder", Endpoints: [] });
    expect(evidenceOf(pages)).toHaveLength(2);
  });

  it("walks the function list across pages", async () => {
    const f = estate({
      pages: [{ Functions: [fn("a-fn")], NextMarker: "1" }, { Functions: [fn("mcp-two")] }],
      urls: { "mcp-two": url("mcp-two", "NONE") },
    });
    const { r } = await run(f);
    expect(f.calls).toEqual(["list:0", "list:1", "url:mcp-two"]);
    expect(r.counts.functions).toBe(2);
    expect(r.counts.endpoints).toBe(1);
  });

  it("fails the scope when the list cannot be read, and reads no URL", async () => {
    const f = estate({ pages: [accessDenied()] });
    const { r, pages } = await run(f);
    expect(r.receipt).toMatchObject({
      status: "FAILED",
      reason: "AccessDenied",
      expected_actions_denied: [AI_SURFACE_APIS.functions],
    });
    expect(pages).toEqual([]);
    expect(f.calls).toEqual(["list:0"]);
  });

  it("a refused URL read makes the receipt PARTIAL, names the action and stops the fan-out", async () => {
    const f = estate({ urls: { "flowise-prod": accessDenied() } });
    const { r, pages } = await run(f);
    expect(r.receipt).toMatchObject({
      status: "PARTIAL",
      reason: "AccessDenied",
      expected_actions_denied: [AI_SURFACE_APIS.urls],
    });
    expect(pages).toEqual([]);
    expect(f.calls).toEqual(["list:0", "url:flowise-prod"]);
  });

  it.each([false, true])("follows a short URL page and preserves it on second-page denial %s", async (deny) => {
    const t = makeCtx({ region: R });
    const markers: (string | undefined)[] = [];
    const client = reads(estate({ pages: [{ Functions: [fn("mcp-server")] }] }));
    client.listUrlConfigs = (name, marker) => {
      markers.push(marker);
      if (!marker) return Promise.resolve({ ...url(name, "NONE"), NextMarker: "second" });
      if (deny) return Promise.reject(accessDenied());
      return Promise.resolve(url(`${name}:alias`, "AWS_IAM"));
    };
    const r = await collectAiSurface(t.ctx, { clients: { aiSurface: () => client } }, t.sink);
    expect(markers).toEqual([undefined, "second"]);
    expect(r.counts).toMatchObject({ url_reads: 2, endpoints: deny ? 1 : 2 });
    expect(t.pages.map((p) => p.source.page)).toEqual(deny ? [1] : [1, 2]);
    expect(r.receipt).toMatchObject({ status: deny ? "PARTIAL" : "OK", next_token_exhausted: !deny });
  });

  it.each([false, true])(
    "counts the current and untouched functions at the URL limit including retries %s",
    async (retry) => {
      const t = makeCtx({ region: R });
      const client = reads(estate());
      let calls = 0;
      client.listUrlConfigs = () => {
        calls += 1;
        if (retry && calls === 200) return Promise.reject(throttled());
        return Promise.resolve({ NextMarker: String(calls) });
      };
      const r = await collectAiSurface(t.ctx, { clients: { aiSurface: () => client } }, t.sink);
      expect(calls).toBe(200);
      expect(r.counts).toMatchObject({ url_reads: 200, cut: 3 });
      expect(r.receipt).toMatchObject({
        status: "PARTIAL",
        pages_skipped: 3,
        next_token_exhausted: false,
        api_calls: 201,
      });
    },
  );

  it("cuts the fan-out at the bound and says so", async () => {
    const names = Array.from({ length: 205 }, (_, i) => `mcp-${String(i).padStart(3, "0")}`);
    const f = estate({ pages: [{ Functions: names.map((n) => fn(n)) }], urls: {} });
    const { r } = await run(f);
    expect(r.counts).toMatchObject({ functions: 205, classified: 205, url_reads: 200, cut: 5 });
    expect(r.receipt).toMatchObject({ status: "PARTIAL", reason: "BudgetExhausted" });
  });

  it("an exhausted call budget stops cleanly with a PARTIAL receipt", async () => {
    const f = estate();
    const { r } = await run(f, { max: 2 });
    expect(r.receipt.status).toBe("PARTIAL");
    expect(r.receipt.reason).toBe("BudgetExhausted");
    expect(r.counts.url_reads).toBe(1);
  });

  it("adapts the SDK client's two commands", async () => {
    const sent: unknown[] = [];
    const client = {
      send: (c: { constructor: { name: string }; input: unknown }) => {
        sent.push([c.constructor.name, c.input]);
        return Promise.resolve({});
      },
    };
    const adapted = aiSurfaceReadsFrom(client as never);
    await adapted.listFunctions("m");
    await adapted.listUrlConfigs("f", "n");
    expect(sent).toEqual([
      ["ListFunctionsCommand", { MaxItems: 50, Marker: "m" }],
      ["ListFunctionUrlConfigsCommand", { FunctionName: "f", Marker: "n", MaxItems: 50 }],
    ]);
  });
});

describe("ai-surface pages into evidence", () => {
  it("makes one ai.endpoint record per URL with the tooling class, the auth type and the open-CORS flag", async () => {
    const { pages } = await run(estate());
    const records = evidenceOf(pages);
    expect(records.map((x) => x.kind)).toEqual(["ai.endpoint", "ai.endpoint"]);
    const open = records.find((x) => x.material.AuthType === "NONE") as EvidenceRecord;
    expect(open.resource.type).toBe("AWS::Lambda::Url");
    expect(open.material).toMatchObject({ Tooling: "mcp-server", AuthType: "NONE", CorsOpen: true });
    const iam = records.find((x) => x.material.AuthType === "AWS_IAM") as EvidenceRecord;
    expect(iam.material).toMatchObject({ Tooling: "model-server", CorsOpen: false });
    expect(JSON.stringify(records)).not.toContain(SECRET);
  });
});
