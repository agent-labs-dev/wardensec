import { z } from "zod";
import type { AccountId, Region } from "../../model/primitives.js";
import { ReceiptBuilder } from "../receipt.js";
import { absorb, absorbSingle, callOnce, paginate, rawPage } from "./paginate.js";
import type { CollectorResult, PageSink, ScopeContext } from "./types.js";

// cicd-identity collector (per region): the CI/CD identities an account keeps in CodeBuild.

export const CICD_APIS = {
  list: "codebuild:ListProjects",
  batch: "codebuild:BatchGetProjects",
  credentials: "codebuild:ListSourceCredentials",
} as const;

export const BATCH_SIZE = 100;

// The three reads, over the SDK's own answers; the run's factory builds them from its client.
export interface CicdReads {
  listProjects(nextToken?: string): Promise<unknown>;
  batchGetProjects(names: readonly string[]): Promise<unknown>;
  listSourceCredentials(): Promise<unknown>;
}

export interface CicdClientFactory {
  // null: this build or route has no CodeBuild client; the scope is not read and leaves no receipt.
  cicd(account: AccountId, region: Region): CicdReads | null;
}

export interface CicdDeps {
  clients: CicdClientFactory;
}

export interface CicdCounts {
  projects: number;
  credentials: number;
}

export interface CicdResult extends CollectorResult {
  counts: CicdCounts;
}

export const SOURCE_TYPES = [
  "CODECOMMIT",
  "CODEPIPELINE",
  "GITHUB",
  "GITHUB_ENTERPRISE",
  "GITLAB",
  "GITLAB_SELF_MANAGED",
  "BITBUCKET",
  "S3",
  "NO_SOURCE",
] as const;
export const AUTH_TYPES = [
  "OAUTH",
  "BASIC_AUTH",
  "PERSONAL_ACCESS_TOKEN",
  "CODECONNECTIONS",
  "SECRETS_MANAGER",
] as const;
// Events whose code the author of a pull request, or any workflow job in the repository, controls.
export const UNTRUSTED_EVENTS = [
  "PULL_REQUEST_CREATED",
  "PULL_REQUEST_UPDATED",
  "PULL_REQUEST_REOPENED",
  "WORKFLOW_JOB_QUEUED",
] as const;
export const WEBHOOK_EVENTS = [
  "PUSH",
  "PULL_REQUEST_CREATED",
  "PULL_REQUEST_UPDATED",
  "PULL_REQUEST_REOPENED",
  "PULL_REQUEST_MERGED",
  "PULL_REQUEST_CLOSED",
  "RELEASED",
  "PRERELEASED",
  "WORKFLOW_JOB_QUEUED",
] as const;

// Words that make a variable name read as a credential. A count only; the name never leaves.
const SECRET_NAME = /(secret|token|passw(or)?d|passwd|api[_-]?key|access[_-]?key|private[_-]?key|credential)/i;
// An actor filter gates only when it is an anchored list of literal account ids: `^123$`, `^(123|456)$`.
const ACTOR_GATE = /^\^(\d+(\|\d+)*|\(\d+(\|\d+)*\))\$$/;

const opt = z.string().optional();
const loose = <T extends z.ZodRawShape>(shape: T) => z.looseObject(shape);

const Listed = loose({ projects: z.array(z.string()).optional(), nextToken: opt });
type Listed = z.infer<typeof Listed>;

const Filter = loose({ type: opt, pattern: opt, excludeMatchedPattern: z.boolean().optional() });
const Project = loose({
  name: opt,
  arn: opt,
  serviceRole: opt,
  source: loose({
    type: opt,
    buildspec: opt,
    auth: loose({ type: opt }).optional(),
  }).optional(),
  environment: loose({
    type: opt,
    image: opt,
    privilegedMode: z.boolean().optional(),
    environmentVariables: z.array(loose({ name: opt, type: opt })).optional(),
  }).optional(),
  projectVisibility: opt,
  badge: loose({ badgeEnabled: z.boolean().optional() }).optional(),
  webhook: loose({ filterGroups: z.array(z.array(Filter)).optional() }).optional(),
});
type Project = z.infer<typeof Project>;
const Batch = loose({ projects: z.array(Project).optional(), projectsNotFound: z.array(z.string()).optional() });
type Batch = z.infer<typeof Batch>;

const Credentials = loose({
  sourceCredentialsInfos: z.array(loose({ arn: opt, serverType: opt, authType: opt })).optional(),
});
type Credentials = z.infer<typeof Credentials>;

const defined = <T extends Record<string, unknown>>(o: T): Partial<T> =>
  Object.fromEntries(Object.entries(o).filter(([, v]) => v !== undefined)) as Partial<T>;

const oneOf = <const T extends readonly string[]>(list: T, v: string | undefined): T[number] | undefined =>
  v !== undefined && (list as readonly string[]).includes(v) ? (v as T[number]) : undefined;

const tokens = (pattern: string | undefined): string[] =>
  (pattern ?? "")
    .split(",")
    .map((t) => t.trim())
    .filter((t) => t !== "");

interface WebhookFacts {
  groups: number;
  events: string[];
  untrusted: boolean;
  gated: boolean;
}

// A group is open to untrusted code when its event filter does not rule every untrusted event out: no event filter
// fires on every event, an include list names one, an exclude list leaves one.
function webhookFacts(groups: readonly (readonly z.infer<typeof Filter>[])[]): WebhookFacts {
  // A webhook with no filter groups builds every push and every pull request: open, ungated.
  if (groups.length === 0) return { groups: 0, events: [], untrusted: true, gated: false };
  const events = new Set<string>();
  let untrusted = false;
  let gated = true;
  for (const g of groups) {
    const eventFilter = g.find((f) => f.type === "EVENT");
    const named = tokens(eventFilter?.pattern).filter((t) => (WEBHOOK_EVENTS as readonly string[]).includes(t));
    let open: boolean;
    if (eventFilter === undefined) open = true;
    else if (eventFilter.excludeMatchedPattern === true) open = UNTRUSTED_EVENTS.some((e) => !named.includes(e));
    else {
      open = named.some((e) => (UNTRUSTED_EVENTS as readonly string[]).includes(e));
      for (const e of named) events.add(e);
    }
    if (!open) continue;
    untrusted = true;
    const actor = g.some(
      (f) =>
        f.type === "ACTOR_ACCOUNT_ID" && f.excludeMatchedPattern !== true && ACTOR_GATE.test((f.pattern ?? "").trim()),
    );
    if (!actor) gated = false;
  }
  return { groups: groups.length, events: [...events].sort(), untrusted, gated: untrusted && gated };
}

function projectBody(p: Project): Record<string, unknown> {
  const vars = p.environment?.environmentVariables ?? [];
  const wh = p.webhook === undefined ? undefined : webhookFacts(p.webhook.filterGroups ?? []);
  const image = p.environment?.image;
  return defined({
    name: p.name,
    arn: p.arn,
    serviceRole: p.serviceRole,
    sourceType: oneOf(SOURCE_TYPES, p.source?.type),
    sourceAuthType: oneOf(AUTH_TYPES, p.source?.auth?.type),
    buildspecInline: p.source === undefined ? undefined : (p.source.buildspec ?? "").includes("\n"),
    environmentType: p.environment?.type?.replace(/[^A-Za-z0-9_-]/g, ""),
    imageKind: image === undefined ? undefined : image.startsWith("aws/codebuild/") ? "managed" : "custom",
    privilegedMode: p.environment?.privilegedMode,
    envPlaintext: vars.filter((v) => (v.type ?? "PLAINTEXT") === "PLAINTEXT").length,
    envParameterStore: vars.filter((v) => v.type === "PARAMETER_STORE").length,
    envSecretsManager: vars.filter((v) => v.type === "SECRETS_MANAGER").length,
    // A secret-looking name on a plaintext variable: the same name pointing at Secrets Manager or Parameter Store is the fix.
    envSecretNamed: vars.filter((v) => (v.type ?? "PLAINTEXT") === "PLAINTEXT" && SECRET_NAME.test(v.name ?? ""))
      .length,
    visibility: oneOf(["PUBLIC_READ", "PRIVATE"] as const, p.projectVisibility),
    badgeEnabled: p.badge?.badgeEnabled,
    webhook: wh !== undefined,
    webhookGroups: wh?.groups ?? 0,
    ...(wh === undefined
      ? {}
      : { webhookEvents: wh.events, webhookUntrustedEvents: wh.untrusted, webhookActorGated: wh.gated }),
  });
}

function credentialsBody(o: Credentials): Record<string, unknown> {
  return {
    sourceCredentials: (o.sourceCredentialsInfos ?? []).map((c) =>
      // `resource` (the secret's ARN or the token's reference) is dropped here, at the boundary.
      defined({ arn: c.arn, serverType: oneOf(SOURCE_TYPES, c.serverType), authType: oneOf(AUTH_TYPES, c.authType) }),
    ),
  };
}

// The pages' bodies for raw SDK answers, for a caller that builds pages without a client (the self-play estate,
// src/selfplay/estate.ts): the same projection the collector puts on every page, so the replay cannot be kinder than a
// run.
export function projectionOfProjects(projects: readonly unknown[]): Record<string, unknown> {
  return { projects: projects.map((p) => projectBody(Project.parse(p))) };
}

export function projectionOfCredentials(infos: readonly unknown[]): Record<string, unknown> {
  return credentialsBody(Credentials.parse({ sourceCredentialsInfos: infos }));
}

export async function collectCicdIdentity(ctx: ScopeContext, deps: CicdDeps, sink: PageSink): Promise<CicdResult> {
  if (ctx.region === "global")
    throw new RangeError("cicd-identity collector runs per region, never on the global scope");
  const region: Region = ctx.region;
  const reads = deps.clients.cicd(ctx.account, region);
  if (reads === null) throw new RangeError("cicd-identity collector was given no client for this scope");
  const receipt = new ReceiptBuilder("cicd-identity", { account: ctx.account, region }, ctx.clock);
  const bucket = `codebuild/${ctx.account}/${region}`;
  const counts: CicdCounts = { projects: 0, credentials: 0 };

  const names: string[] = [];
  const listed = await paginate<Listed>(
    ctx,
    receipt,
    {
      api: CICD_APIS.list,
      bucket,
      request: {},
      send: async (token) => Listed.parse(await reads.listProjects(token)),
      nextToken: (o) => o.nextToken,
      items: (o) => o.projects?.length ?? 0,
      // Names are customer text: the page this call leaves in the receipt trail carries a count alone.
      body: (o) => ({ projectCount: o.projects?.length ?? 0 }),
    },
    (env) => {
      names.push(...(env.out.projects ?? []));
    },
  );
  absorb(receipt, listed, { primary: true, action: CICD_APIS.list });
  if (receipt.isFailed) return { receipt: receipt.finish(), counts };

  for (let i = 0; i < names.length; i += BATCH_SIZE) {
    const chunk = names.slice(i, i + BATCH_SIZE);
    const r = await callOnce<Batch>(ctx, receipt, {
      api: CICD_APIS.batch,
      bucket,
      request: { names: chunk.length },
      send: async () => Batch.parse(await reads.batchGetProjects(chunk)),
      body: (o) => ({ projects: (o.projects ?? []).map(projectBody) }),
      items: (o) => o.projects?.length ?? 0,
    });
    if (!r.ok) {
      absorbSingle(receipt, r, { action: CICD_APIS.batch });
      break;
    }
    const returned = new Set(r.env.out.projects?.map((p) => p.name));
    const missing = new Set(r.env.out.projectsNotFound);
    for (const name of new Set(chunk)) {
      if (missing.has(name)) receipt.listedReadGap(CICD_APIS.batch, "vanished");
      else if (!returned.has(name)) receipt.listedReadGap(CICD_APIS.batch, "unread");
    }
    counts.projects += r.env.items;
    await sink(rawPage("cicd-identity", ctx, { api: CICD_APIS.batch, request: { names: chunk.length } }, r.env));
  }

  const c = await callOnce<Credentials>(ctx, receipt, {
    api: CICD_APIS.credentials,
    bucket,
    request: {},
    send: async () => Credentials.parse(await reads.listSourceCredentials()),
    body: credentialsBody,
    items: (o) => o.sourceCredentialsInfos?.length ?? 0,
  });
  if (c.ok) {
    counts.credentials += c.env.items;
    await sink(rawPage("cicd-identity", ctx, { api: CICD_APIS.credentials, request: {} }, c.env));
  } else absorbSingle(receipt, c, { action: CICD_APIS.credentials });
  return { receipt: receipt.finish(), counts };
}
