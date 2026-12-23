import { type LambdaClient, ListFunctionsCommand, ListFunctionUrlConfigsCommand } from "@aws-sdk/client-lambda";
import { z } from "zod";
import type { AccountId, IamAction, Region } from "../../model/primitives.js";
import { ReceiptBuilder } from "../receipt.js";
import { FUNCTIONS_MAX, LIST_PAGE } from "./lambda.js";
import { absorb, FANOUT_HALTING, paginate, rawPage } from "./paginate.js";
import type { CollectorResult, PageSink, ScopeContext } from "./types.js";

// AI and agent surface collector (per region): which Lambda functions serve model tooling, an agent builder or an MCP
// server, and how their function URLs authenticate. The function URL's own address, its CORS origins and headers never
// leave; only "CORS allows every origin" does, as a boolean.

export const AI_SURFACE_APIS = {
  functions: "lambda:ListFunctions",
  urls: "lambda:ListFunctionUrlConfigs",
} as const;

// URL reads per scope. A region naming more classified functions is cut and the cut is counted.
export const URL_READS_MAX = 200;
const NAME_MAX = 256;
const ARN_MAX = 2_048;

export const TOOLING_CLASSES = [
  "model-server",
  "mcp-server",
  "agent-builder",
  "agent-ui",
  "notebook",
  "ml-platform",
] as const;
export type ToolingClass = (typeof TOOLING_CLASSES)[number];

// Marker phrases: runs of whole name parts (hyphen-joined here).
const TOOLING_MARKERS: Readonly<Record<ToolingClass, readonly string[]>> = {
  "model-server": [
    "ollama",
    "vllm",
    "litellm",
    "localai",
    "llama-cpp",
    "llamacpp",
    "koboldcpp",
    "text-generation-inference",
    "text-generation-webui",
    "comfyui",
    "stable-diffusion-webui",
  ],
  "mcp-server": ["mcp", "modelcontextprotocol"],
  "agent-builder": ["langflow", "flowise", "dify", "n8n", "langserve"],
  "agent-ui": ["open-webui", "openwebui", "librechat", "anythingllm", "lobe-chat", "lobechat"],
  notebook: ["jupyter", "jupyterlab", "jupyterhub"],
  "ml-platform": ["mlflow", "gradio", "bentoml"],
};

const CODING_AGENT_MARKERS: readonly string[] = [
  "claude",
  "claude-code",
  "claudecode",
  "codex",
  "cursor",
  "copilot",
  "devin",
  "aider",
  "windsurf",
  "cline",
  "openhands",
  "open-hands",
];

// Longer than any name or image reference a real estate uses; longer input is not classified (it is also not scanned:
// the bound keeps hostile text from costing time).
const CLASSIFY_MAX = 512;

function parts(text: string): string[] {
  if (text.length === 0 || text.length > CLASSIFY_MAX) return [];
  return text
    .toLowerCase()
    .split(/[^a-z0-9]+/)
    .filter((p) => p !== "");
}

function hasPhrase(tokens: readonly string[], phrase: string): boolean {
  const want = phrase.split("-");
  for (let i = 0; i + want.length <= tokens.length; i += 1) {
    if (want.every((w, j) => tokens[i + j] === w)) return true;
  }
  return false;
}

// An image reference without its registry host, tag or digest. The host is the first segment when it looks like one.
function imageNameOf(ref: string): string {
  let r = ref;
  const at = r.indexOf("@");
  if (at >= 0) r = r.slice(0, at);
  const slash = r.indexOf("/");
  if (slash > 0) {
    const first = r.slice(0, slash);
    if (first.includes(".") || first.includes(":") || first === "localhost") r = r.slice(slash + 1);
  }
  const lastSlash = r.lastIndexOf("/");
  const colon = r.lastIndexOf(":");
  if (colon > lastSlash) r = r.slice(0, colon);
  return r;
}

// The tooling class of an image reference or a function name, or undefined.
export function classifyAiTooling(refOrName: string): ToolingClass | undefined {
  if (refOrName.length > CLASSIFY_MAX) return undefined;
  const tokens = parts(imageNameOf(refOrName));
  if (tokens.length === 0) return undefined;
  for (const cls of TOOLING_CLASSES) {
    if (TOOLING_MARKERS[cls].some((m) => hasPhrase(tokens, m))) return cls;
  }
  return undefined;
}

// Whether an identity's name says it is a coding agent (an AI assistant that writes and runs code).
export function classifyCodingAgent(name: string): boolean {
  const tokens = parts(name);
  return tokens.length > 0 && CODING_AGENT_MARKERS.some((m) => hasPhrase(tokens, m));
}

// The two reads, over the SDK's own answers; the run's factory builds them from its client.
export interface AiSurfaceReads {
  listFunctions(marker: string | undefined): Promise<unknown>;
  listUrlConfigs(functionName: string, marker: string | undefined): Promise<unknown>;
}

export interface AiSurfaceClientFactory {
  // null: this build or route has no Lambda client; the scope is not read and leaves no receipt.
  aiSurface(account: AccountId, region: Region): AiSurfaceReads | null;
}

export interface AiSurfaceDeps {
  clients: AiSurfaceClientFactory;
}

export function aiSurfaceReadsFrom(client: LambdaClient): AiSurfaceReads {
  return {
    listFunctions: (marker) => client.send(new ListFunctionsCommand({ MaxItems: LIST_PAGE, Marker: marker })),
    listUrlConfigs: (functionName, marker) =>
      client.send(
        new ListFunctionUrlConfigsCommand({ FunctionName: functionName, Marker: marker, MaxItems: LIST_PAGE }),
      ),
  };
}

export interface AiSurfaceCounts {
  functions: number;
  classified: number;
  url_reads: number;
  endpoints: number;
  cut: number;
}

export interface AiSurfaceResult extends CollectorResult {
  counts: AiSurfaceCounts;
}

const opt = z.string().optional();
const loose = <T extends z.ZodRawShape>(shape: T) => z.looseObject(shape);

const FunctionList = loose({
  Functions: z
    .array(
      loose({
        FunctionName: opt,
        FunctionArn: opt,
        Handler: opt,
        Layers: z.array(loose({ Arn: opt })).optional(),
      }),
    )
    .optional(),
  NextMarker: opt,
});

const UrlList = loose({
  FunctionUrlConfigs: z
    .array(
      loose({
        FunctionArn: opt,
        AuthType: opt,
        Cors: loose({ AllowOrigins: z.array(z.string()).optional() }).optional(),
      }),
    )
    .optional(),
  NextMarker: opt,
});

interface Named {
  name: string;
  arn: string;
  tooling: ToolingClass;
}
interface Listed {
  functions: Named[];
  total: number;
  next: string | undefined;
}
interface Endpoint {
  FunctionArn: string;
  AuthType: "NONE" | "AWS_IAM";
  CorsOpen: boolean;
}
interface Urls {
  endpoints: Endpoint[];
  next: string | undefined;
}

const text = (v: string | undefined, max: number): string | undefined =>
  v !== undefined && v !== "" && v.length <= max ? v : undefined;

// The only place a ListFunctions answer is read: the classified functions' names and ARNs, and the count of all.
function projectList(raw: unknown): Listed {
  const out = FunctionList.parse(raw);
  const functions: Named[] = [];
  for (const f of out.Functions ?? []) {
    const name = text(f.FunctionName, NAME_MAX);
    const arn = text(f.FunctionArn, ARN_MAX);
    if (name === undefined || arn === undefined) continue;
    // Inspect the entry point and layer names locally. Only the closed tooling class reaches the URL page.
    let tooling = classifyAiTooling(name) ?? classifyAiTooling(f.Handler ?? "");
    for (const layer of f.Layers ?? []) {
      if (tooling !== undefined) break;
      const layerName = text(layer.Arn, ARN_MAX)?.split(":");
      if (layerName?.[5] === "layer") tooling = classifyAiTooling(layerName[6] ?? "");
    }
    if (tooling !== undefined) functions.push({ name, arn, tooling });
  }
  return { functions, total: out.Functions?.length ?? 0, next: text(out.NextMarker, ARN_MAX) };
}

// The only place a ListFunctionUrlConfigs answer is read.
function projectUrls(raw: unknown): Urls {
  const out = UrlList.parse(raw);
  const endpoints: Endpoint[] = [];
  for (const c of out.FunctionUrlConfigs ?? []) {
    const arn = text(c.FunctionArn, ARN_MAX);
    if (arn === undefined || (c.AuthType !== "NONE" && c.AuthType !== "AWS_IAM")) continue;
    endpoints.push({
      FunctionArn: arn,
      AuthType: c.AuthType,
      CorsOpen: (c.Cors?.AllowOrigins ?? []).includes("*"),
    });
  }
  return { endpoints, next: text(out.NextMarker, ARN_MAX) };
}

export async function collectAiSurface(
  ctx: ScopeContext,
  deps: AiSurfaceDeps,
  sink: PageSink,
): Promise<AiSurfaceResult> {
  if (ctx.region === "global") throw new RangeError("ai-surface collector runs per region, never on the global scope");
  const region: Region = ctx.region;
  const reads = deps.clients.aiSurface(ctx.account, region);
  if (reads === null) throw new RangeError("ai-surface collector was given no client for this scope");
  const receipt = new ReceiptBuilder("ai-surface", { account: ctx.account, region }, ctx.clock);
  const bucket = `lambda/${ctx.account}/${region}`;
  const counts: AiSurfaceCounts = { functions: 0, classified: 0, url_reads: 0, endpoints: 0, cut: 0 };
  const done = (): AiSurfaceResult => ({ receipt: receipt.finish(), counts });

  const found: Named[] = [];
  let seen = 0;
  // Set when the bound stopped the listing while ListFunctions still named a next page (see lambda.ts).
  let cappedWithMore = false;
  const listed = await paginate<Listed>(
    ctx,
    receipt,
    {
      api: AI_SURFACE_APIS.functions,
      bucket,
      request: { MaxItems: LIST_PAGE },
      send: async (marker) => projectList(await reads.listFunctions(marker)),
      nextToken: (o) => {
        if (seen < FUNCTIONS_MAX) return o.next;
        if (o.next !== undefined) cappedWithMore = true;
        return undefined;
      },
      items: (o) => o.total,
      body: (o) => ({ items: o.total, classified: o.functions.length }),
    },
    (env) => {
      seen += env.out.total;
      found.push(...env.out.functions);
    },
  );
  absorb(receipt, listed, { primary: true, action: AI_SURFACE_APIS.functions as IamAction });
  if (cappedWithMore) {
    receipt.partial("BudgetExhausted");
    receipt.undrained();
  }
  if (receipt.isFailed) return done();
  found.sort((a, b) => (a.arn < b.arn ? -1 : a.arn > b.arn ? 1 : 0));
  counts.functions = seen;
  counts.classified = found.length;

  for (const [i, f] of found.entries()) {
    const urls = await paginate<Urls>(
      ctx,
      receipt,
      {
        api: AI_SURFACE_APIS.urls,
        bucket,
        request: {},
        callCapReached: () => counts.url_reads >= URL_READS_MAX,
        send: async (marker) => {
          counts.url_reads += 1;
          return projectUrls(await reads.listUrlConfigs(f.name, marker));
        },
        nextToken: (o) => o.next,
        rejectRepeatedTokens: true,
        body: (o) => ({ Tooling: f.tooling, Endpoints: o.endpoints }),
        items: (o) => o.endpoints.length,
      },
      async (env) => {
        counts.endpoints += env.items;
        await sink(rawPage("ai-surface", ctx, { api: AI_SURFACE_APIS.urls, request: {} }, env));
      },
    );
    absorb(receipt, urls, { action: AI_SURFACE_APIS.urls as IamAction });
    if (urls.stop === undefined) continue;
    if (FANOUT_HALTING.has(urls.stop) || urls.stop === "AccessDenied") {
      if (urls.stop === "ApiBudget") counts.cut = found.length - i;
      receipt.pagesSkipped(found.length - i - (urls.stop === "ApiBudget" ? 0 : 1));
      break;
    }
  }
  return done();
}
