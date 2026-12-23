import { z } from "zod";
import { type AlbFailure, type AlbFetch, type AlbKeySource, HttpAlbKeySource } from "../console/alb.js";
import { classifyAwsError } from "../obs/errors.js";
import { type ObsLine, obsLine } from "../obs/line.js";
import { authorize } from "./auth.js";
import { memoizedAws } from "./aws.js";
import { AwsCallError } from "./aws-call.js";
import { type BundleFiles, bundleFiles, responderBundlePaths } from "./bundle.js";
import { runChecklist, setupOpenDays, showsOnlyFinish } from "./checks/index.js";
import { type EdgeProbe, type PublicDns, type ReadOnlyAws, readOnlyAws } from "./checks/types.js";
import {
  CONSOLE_CHECKS_SIGNING,
  edgeStackFacts,
  type ResponderSettings,
  readStack,
  responderSettings,
  type SigningPasskeySource,
  type StackRecord,
} from "./context.js";
import { edgeNames, stackUuidOf } from "./contract.js";
import { PAGE, RESPONDER_BUNDLE_REMEDY, RESPONSES } from "./copy.js";
import { publicDns } from "./dns.js";
import { ESTATE_BUDGET_MS, readEstate } from "./estate.js";
import { renderChecklist } from "./pages/checklist.js";
import { messagePage, newNonce, pageHeaders } from "./pages/layout.js";
import { edgeProbe } from "./probe.js";
import type { ReleaseManifest } from "./release.js";

// The setup responder (stream G): the Lambda target behind the load balancer's signed-in /install rule, alive from
// Launch 2 until Finish.

export interface AlbLambdaEvent {
  requestContext?: { elb?: { targetGroupArn?: string } };
  httpMethod?: string;
  path?: string;
  queryStringParameters?: Readonly<Record<string, string | undefined>> | null;
  multiValueQueryStringParameters?: Readonly<Record<string, readonly string[] | undefined>> | null;
  headers?: Readonly<Record<string, string | undefined>> | null;
  multiValueHeaders?: Readonly<Record<string, readonly string[] | undefined>> | null;
  body?: string | null;
  isBase64Encoded?: boolean;
}

export interface AlbLambdaResult {
  statusCode: number;
  statusDescription: string;
  headers: Record<string, string>;
  // Present only when the target group sends multi-value headers, which expects the same shape back.
  multiValueHeaders?: Record<string, string[]>;
  body: string;
  isBase64Encoded: false;
}

// Why a request was refused or failed. Closed: the load balancer's own failures come from src/console/alb.ts.
export type ResponderReason =
  | "method"
  | "settings"
  | AlbFailure
  | "not_listed"
  | "path"
  | "stack_unreadable"
  | "stack_missing"
  | "exception";

export interface ResponderDeps {
  env: Readonly<Record<string, string | undefined>>;
  now: () => Date;
  keys: (region: string) => AlbKeySource;
  // The page's allowlisted caller for a region; each request wraps it in its own memo.
  aws: (region: string) => ReadOnlyAws;
  dns: PublicDns;
  probe: (hosts: readonly string[]) => EdgeProbe;
  bundle: BundleFiles;
  signing: SigningPasskeySource;
  log: ObsLine;
  nonce?: () => string;
  budgetMs?: number;
}

export const INSTALL_PATHS: ReadonlySet<string> = new Set(["/install", "/install/"]);

const STATUS_TEXT: Readonly<Record<number, string>> = {
  200: "OK",
  401: "Unauthorized",
  403: "Forbidden",
  404: "Not Found",
  405: "Method Not Allowed",
  500: "Internal Server Error",
  503: "Service Unavailable",
};

const SecretCreated = z.object({ CreatedDate: z.date().optional(), DeletedDate: z.date().optional() });

function response(
  status: number,
  nonce: string,
  body: string,
  listed: boolean,
  extra: Readonly<Record<string, string>> = {},
): AlbLambdaResult {
  const headers = { ...pageHeaders(nonce), ...extra };
  const result: AlbLambdaResult = {
    statusCode: status,
    statusDescription: `${status} ${STATUS_TEXT[status] ?? "Unknown"}`,
    headers,
    body,
    isBase64Encoded: false,
  };
  if (listed) result.multiValueHeaders = Object.fromEntries(Object.entries(headers).map(([k, v]) => [k, [v]]));
  return result;
}

// Since when setup has been open: the one-time code's secret was created with the setup plane and is recreated when it
// reopens; the edge stack's own creation stands in when the secret cannot be described.
async function setupOpenSince(aws: ReadOnlyAws, settings: ResponderSettings, stack: StackRecord): Promise<Date> {
  const names = edgeNames(
    settings.account,
    stackUuidOf(stack.id) ?? "",
    stack.parameters.InstallId ?? "",
    stack.parameters.ConsoleTargetNaming === "install",
    stack.parameters.EdgeGeneration ?? "1",
  );
  if (!names.ok) return stack.createdAt;
  try {
    const secret = await aws.call(
      "secretsmanager",
      "DescribeSecret",
      { SecretId: names.names.bootstrapSecret },
      SecretCreated,
    );
    return secret.CreatedDate !== undefined && secret.DeletedDate === undefined ? secret.CreatedDate : stack.createdAt;
  } catch {
    return stack.createdAt;
  }
}

// The responder zip carries capabilities.json but not release.json, which names the zip's own digest and so cannot be
// inside it.
function releaseFacts(stack: StackRecord, bundle: BundleFiles, settings: ResponderSettings): ReleaseManifest {
  let capabilities = "";
  try {
    capabilities = bundle.capabilities().sha256;
  } catch {
    capabilities = "";
  }
  return {
    v: 1,
    release: stack.parameters.Release ?? "",
    commit: "",
    created: "",
    region: settings.region,
    files: {},
    capabilities_sha256: capabilities,
  };
}

// A read that must not be able to hold the page open: whatever it was going to answer, after budgetMs it is null and
// the page says it could not assemble it.
async function withinBudget<T>(read: Promise<T>, budgetMs: number): Promise<T | null> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  const budget = new Promise<null>((resolve) => {
    timer = setTimeout(() => resolve(null), budgetMs);
  });
  try {
    return await Promise.race([read, budget]);
  } catch {
    return null;
  } finally {
    clearTimeout(timer);
  }
}

// The reason as its closed type, so the log line's field is a member of ResponderReason and nothing wider.
const reasonOf = (r: ResponderReason): ResponderReason => r;

export function createHandler(deps: ResponderDeps): (event: AlbLambdaEvent) => Promise<AlbLambdaResult> {
  return async (event) => {
    const nonce = (deps.nonce ?? newNonce)();
    const listed = event.multiValueHeaders !== undefined && event.multiValueHeaders !== null;
    const message = (status: number, sentence: string, extra?: Readonly<Record<string, string>>) =>
      response(status, nonce, messagePage({ nonce, heading: PAGE.title, sentence }), listed, extra);
    try {
      if (event.httpMethod !== "GET") {
        deps.log.warn("install.request.refused", { status: 405, reason: reasonOf("method") });
        return message(405, RESPONSES.methodNotAllowed, { allow: "GET" });
      }
      const parsed = responderSettings(deps.env);
      if (!parsed.ok) {
        deps.log.error("install.request.failed", { status: 500, reason: reasonOf("settings") });
        return message(500, RESPONSES.misconfigured(parsed.invalid));
      }
      const settings = parsed.settings;
      const now = deps.now();

      const auth = await authorize(event, settings, deps.keys(settings.region), now.getTime());
      if (!auth.ok) {
        if (auth.status === 403) {
          deps.log.warn("install.request.refused", { status: 403, reason: reasonOf(auth.reason) });
          return message(403, RESPONSES.notListed(settings.edgeStackName));
        }
        deps.log.warn("install.request.refused", { status: auth.status, reason: reasonOf(auth.reason) });
        const sentence =
          auth.status === 503
            ? RESPONSES.keysUnavailable
            : auth.listed
              ? RESPONSES.listedHeaders
              : RESPONSES.unauthenticated;
        return message(auth.status, sentence);
      }
      if (!INSTALL_PATHS.has(event.path ?? "")) {
        deps.log.warn("install.request.refused", { status: 404, reason: reasonOf("path") });
        return message(404, RESPONSES.notFound);
      }

      const aws = memoizedAws(deps.aws(settings.region));
      let stack: StackRecord | null;
      try {
        stack = await readStack(aws, settings.edgeStackName);
      } catch (e) {
        const code = e instanceof AwsCallError ? e.code : "Error";
        deps.log.error("install.request.failed", {
          status: 503,
          reason: reasonOf("stack_unreadable"),
          error_class: classifyAwsError(code, e instanceof AwsCallError ? e.httpStatus : null),
        });
        return message(
          503,
          RESPONSES.stackUnreadable(settings.edgeStackName, "cloudformation", "DescribeStacks", code),
        );
      }
      if (stack === null) {
        deps.log.error("install.request.failed", { status: 503, reason: reasonOf("stack_missing") });
        return message(503, RESPONSES.stackMissing(settings.edgeStackName));
      }

      const since = await setupOpenSince(aws, settings, stack);
      const mode = { onlyFinish: showsOnlyFinish(since, now), openDays: setupOpenDays(since, now) };
      const ctx = {
        aws,
        dns: deps.dns,
        probe: deps.probe([settings.consoleHostname, settings.signingHostname]),
        release: releaseFacts(stack, deps.bundle, settings),
        stack: edgeStackFacts(stack),
        now,
      };
      // The estate screen and the rows are read together, from the same memoized caller, so the two views of the estate
      // on one page are one moment's reads and not two.
      const [results, estate] = await Promise.all([
        runChecklist({ settings, bundle: deps.bundle, signing: deps.signing }, ctx, mode, deps.budgetMs),
        // Past day 14 the page runs no row but Finish, and it reads no estate either: the answer at that point is to
        // close setup, not to price it again.
        mode.onlyFinish ? null : withinBudget(readEstate(ctx, settings), ESTATE_BUDGET_MS),
      ]);
      const page = renderChecklist(
        {
          settings,
          viewerEmail: auth.email,
          results,
          openDays: mode.openDays,
          onlyFinish: mode.onlyFinish,
          estate,
        },
        nonce,
      );
      deps.log.info("install.request.served", {
        status: 200,
        rows: results.map((r) => r.id),
        open: results.filter((r) => r.status !== "done" && r.status !== "not_needed").map((r) => r.id),
      });
      return response(200, nonce, page.html, listed);
    } catch {
      deps.log.error("install.request.failed", { status: 500, reason: reasonOf("exception") });
      return message(500, RESPONSES.failed);
    }
  };
}

// ---- production ----

// The key service answers within a Lambda invocation or not at all.
export const KEY_FETCH_TIMEOUT_MS = 3000;

const boundedFetch: AlbFetch = (url, init) =>
  globalThis.fetch(url, {
    ...init,
    signal:
      init.signal === undefined || init.signal === null
        ? AbortSignal.timeout(KEY_FETCH_TIMEOUT_MS)
        : AbortSignal.any([init.signal, AbortSignal.timeout(KEY_FETCH_TIMEOUT_MS)]),
  });

export function productionDeps(env: Readonly<Record<string, string | undefined>> = process.env): ResponderDeps {
  const keySources = new Map<string, AlbKeySource>();
  const callers = new Map<string, ReadOnlyAws>();
  return {
    env,
    now: () => new Date(),
    keys: (region) => {
      let source = keySources.get(region);
      if (source === undefined) {
        source = new HttpAlbKeySource(region, boundedFetch);
        keySources.set(region, source);
      }
      return source;
    },
    aws: (region) => {
      let caller = callers.get(region);
      if (caller === undefined) {
        caller = readOnlyAws({ region });
        callers.set(region, caller);
      }
      return caller;
    },
    dns: publicDns(),
    probe: (hosts) => edgeProbe({ hosts }),
    bundle: bundleFiles(responderBundlePaths(env), RESPONDER_BUNDLE_REMEDY),
    signing: CONSOLE_CHECKS_SIGNING,
    log: obsLine({ component: "responder" }),
  };
}

let production: ((event: AlbLambdaEvent) => Promise<AlbLambdaResult>) | undefined;

export function handler(event: AlbLambdaEvent): Promise<AlbLambdaResult> {
  production ??= createHandler(productionDeps());
  return production(event);
}
