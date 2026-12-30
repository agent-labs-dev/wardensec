import { randomBytes } from "node:crypto";
import {
  createServer,
  type IncomingHttpHeaders,
  type IncomingMessage,
  type Server,
  ServerResponse,
  STATUS_CODES,
} from "node:http";
import { gzip } from "node:zlib";
import { FOLD_DEGRADED_CAUSES, type FoldDegradedCause, type FoldState } from "../authority/kernel/fold.js";
import { viewerReadsFrom } from "../authority/words/viewer-notice.js";
import type { ConsoleConfig } from "../model/config.js";
import { errorInfo } from "../obs/errors.js";
import { closedMember, type LogId, logId } from "../obs/fields.js";
import { untrusted } from "../obs/untrusted.js";
import type { DashboardInput } from "../render/dashboard-types.js";
import { escHtml } from "../render/escape.js";
import { VerdictReadError } from "../state/verdict-read.js";
import { beforeFirstSignature } from "./before-signature.js";
import { deploymentNeedsAttention, deploymentOf } from "./defend-deployment.js";
import {
  displayReadFailureShown,
  displayReadOwner,
  showDisplayReadFailures,
  takeDisplayReadFailure,
  withDisplayReads,
} from "./display-reads.js";
import { failedListingWords, firstScanStage } from "./first-scan.js";
import { fontBytes, fontForPath } from "./fonts.js";
import {
  backOf,
  CHROME_SLOT,
  CONSOLE_CSS_PATH,
  CONSOLE_STYLESHEET,
  fillChrome,
  healthPill,
  installedPageTitle,
  type LiveChrome,
  messagePage,
  notFoundPage,
  noticePage,
  type PageChrome,
  SETUP_HEADLINE,
  setupPill,
  shell,
  standaloneErrorPage,
} from "./html.js";
import {
  consoleHeaderOptions,
  css,
  font,
  html,
  isSameOriginPath,
  isSignOut,
  MAX_FORM_BYTES,
  newNonce,
  parseForm,
  SIGN_OUT_COOKIES,
  SIGN_OUT_FORM,
  securityHeaders,
  shouldCompress,
  signOutLocation,
} from "./http.js";
import type { IntentRefusal } from "./intent.js";
import { type LiveRead, readLive } from "./live-read.js";
import { readAlertDelivery } from "./model/alert-delivery.js";
import { displayBoard } from "./model/board-read.js";
import { investigatingCases, sentenceText } from "./model/cases.js";
import { needsShown } from "./model/needs.js";
import { installedInvestigationLanes } from "./model/read-model.js";
import { operatingGap, stateOrUnknown } from "./model/verdict-read.js";
import { beforeSignaturePage, stepLeft } from "./pages/before-signature.js";
import { isOpen } from "./pages/findings.js";
import { currentChecks, HEALTH_NONE, healthChrome, pillState, readHealth, validHealth } from "./pages/health.js";
import { licenseBanner, licensePill, licensePillBefore, readLicense } from "./pages/license.js";
import { renderRefusal } from "./pages/review.js";
import { shellVerdictStrip, viewerControls } from "./pages/verdict-banner.js";
import { cleanRouteQuery, injectQueryNotice } from "./query.js";
import { answering } from "./read-context.js";
import { decideTargetOf, lateReply, otherKeyReply, REGISTER_FORM, REVOKE_FORM, targetPaths } from "./review.js";
import { cachedPeople, doorFor } from "./roles.js";
import { ROUTES } from "./routes/index.js";
import { footerOf, liveStatus } from "./routes/read.js";
import { markTestHtml } from "./test-build-banner.js";
import type { ConsoleDeps, ConsoleResponse, PeopleSource, RequestContext, Route, RouteOrigin } from "./types.js";
import { caseHeadline } from "./words/contain.js";
import { caseEventInPlace, saysNoEvent } from "./words/live-audit.js";
import { REFUSAL_WORDS } from "./words/onboarding.js";
import { readFailures } from "./words/read-failures.js";
import { KEEPERS_ONLY, NOT_INVITED, ROSTER_UNREADABLE, VIEWER_WAITING } from "./words/refusals.js";
import { START_WORDS } from "./words/start.js";
import { STATUS_WORDS } from "./words/status.js";
import { dateTimeWords } from "./words/when.js";

// The console's HTTP front. The gate, in order, each step failing closed: 1.

export interface RawRequest {
  method: string;
  url: string;
  headers: IncomingHttpHeaders;
  // null when the body exceeded the matched route's form cap (MAX_FORM_BYTES unless the route declares its own).
  body: string | null;
}

export interface RawResponse {
  status: number;
  headers: Record<string, string>;
  body: string;
  // A font alone: the response is these bytes and body is empty (http.ts font()).
  bytes?: Uint8Array;
  // GET /signout alone: the load balancer's session cookie cleared (http.ts SIGN_OUT_COOKIES).
  setCookie?: readonly string[];
}

/** The answer's own id, which the log lines of its request carry as `request_id`. */
export const REQUEST_ID_HEADER = "x-warden-request";

/** What open pages poll (routes/live.ts, routes/now.ts). */
const POLLED: ReadonlySet<string> = new Set(["/live.json", "/api/now"]);

const ROLE_RANK = { viewer: 0, keeper: 1 } as const;

// The door reads the people source a deployment names, else the authority's own fold and people key.
const AUTHORITY_PEOPLE = new WeakMap<object, PeopleSource>();
function peopleOf(deps: ConsoleDeps): PeopleSource | undefined {
  if (deps.people !== undefined) return deps.people;
  const a = deps.authority;
  const hmac = a?.emailHmac;
  if (a === undefined || hmac === undefined) return undefined;
  const held = AUTHORITY_PEOPLE.get(a);
  if (held !== undefined) return held;
  const founderEmail = a.genesis?.founderEmail;
  const made = cachedPeople(
    {
      fold: () => a.fold(),
      emailHmac: (e) => hmac.call(a, e),
      ...(founderEmail === undefined ? {} : { founderEmail }),
    },
    () => deps.clock().getTime(),
  );
  AUTHORITY_PEOPLE.set(a, made);
  return made;
}

// Sec-Fetch-Site as the log records it: one of the values browsers send, "absent", or "invalid". Never the header.
const FETCH_SITES = ["same-origin", "same-site", "cross-site", "none"] as const;
export type FetchSite = (typeof FETCH_SITES)[number] | "absent" | "invalid";

// What the request line may add beside its own fields: why an origin or an intent was refused, and the keys involved.
interface RequestExtra {
  origin?: "refused";
  fetch_site?: FetchSite;
  intent?: IntentRefusal;
  intent_key?: LogId<"key_id"> | null;
  intent_issued_key?: LogId<"key_id"> | null;
  role_why?: "founder_fallback" | "unreadable";
  degraded_cause?: FoldDegradedCause | "other";
  live_sha256?: LogId<"commitment_print"> | null;
  genesis_sha256?: LogId<"commitment_print"> | null;
  snapshot_sha256?: LogId<"commitment_print"> | null;
}

// The steps that answer before a route matches name themselves in the request line instead of a template.
const ANSWERED_BEFORE_ROUTE = {
  "(roster)": "roster",
  "(unlisted)": "unlisted",
  "(body)": "body",
  "(unmatched)": "unmatched",
} as const;
type RequestTemplate = keyof typeof ANSWERED_BEFORE_ROUTE | (string & {});

type Answered = (typeof ANSWERED_BEFORE_ROUTE)[keyof typeof ANSWERED_BEFORE_ROUTE] | "route";

function templateFields(template: RequestTemplate): { path: LogId<"route"> | null; answered: Answered } {
  const step = Object.hasOwn(ANSWERED_BEFORE_ROUTE, template)
    ? ANSWERED_BEFORE_ROUTE[template as keyof typeof ANSWERED_BEFORE_ROUTE]
    : null;
  return step === null ? { path: logId("route", template), answered: "route" } : { path: null, answered: step };
}

export function fetchSiteOf(headers: IncomingHttpHeaders): FetchSite {
  const value = headers["sec-fetch-site"];
  if (value === undefined) return "absent";
  return FETCH_SITES.find((site) => site === value) ?? "invalid";
}

function single(headers: IncomingHttpHeaders, name: string): string | undefined {
  const v = headers[name];
  return typeof v === "string" ? v : undefined;
}

// Step 7.
function originAccepted(headers: IncomingHttpHeaders, from: RouteOrigin, cfg: ConsoleConfig): boolean {
  const host = from === "signer" ? cfg.signing_hostname : cfg.hostname;
  if (host === undefined || host === null) return false;
  const site = from === "signer" ? "same-site" : "same-origin";
  return single(headers, "origin") === `https://${host}` && fetchSiteOf(headers) === site;
}

function formIdOf(route: Route, params: Record<string, string>, form: URLSearchParams | null): string | undefined {
  return typeof route.form === "function" ? route.form(params, form) : route.form;
}

/**
 * The request-body cap for the first route this method and path match, as the router itself matches them: the
 * route's own derived bound where it declares one, and the ordinary form cap everywhere else. This is the one
 * place a route's larger bound can widen what the wire reads; an unmatched path never widens it.
 */
function formBytesFor(routes: readonly Route[], method: string, path: string): number {
  const wanted = method.toUpperCase();
  for (const route of routes) {
    if (route.method !== wanted) continue;
    const match = route.pattern.exec(path);
    if (match !== null) return route.maxFormBytes?.({ ...(match.groups ?? {}) }) ?? MAX_FORM_BYTES;
  }
  return MAX_FORM_BYTES;
}

function originRefusal(
  page: Pick<RequestContext, "nonce" | "deps" | "role">,
  route: Route,
  params: Record<string, string>,
  from: RouteOrigin,
  cfg: ConsoleConfig,
): ConsoleResponse {
  if (from === "console") {
    return messagePage(
      page,
      403,
      "Not accepted",
      "This form did not come from Warden's own pages. Open the page again and resubmit.",
    );
  }
  const formId = formIdOf(route, params, null);
  const target = formId === undefined ? null : decideTargetOf(formId);
  const passkeys =
    formId === REGISTER_FORM || formId?.startsWith(`${REGISTER_FORM}:`) === true || formId === REVOKE_FORM;
  const back = passkeys
    ? { href: "/passkeys", label: "Back to Passkeys" }
    : target === null
      ? undefined
      : { href: targetPaths(target).back, label: targetPaths(target).backLabel };
  const host = cfg.signing_hostname ?? "the signing hostname";
  return messagePage(
    page,
    403,
    "Not recorded",
    passkeys
      ? `The signed reply did not come from the signing page at ${host}. Start again from Passkeys.`
      : `The signed reply did not come from the signing page at ${host}. Draft it again from its page.`,
    back,
  );
}

// Step 8's answer on any form but a decide hand-off.
// A form that is refused sends its reader back to the page it was on (the Referer), not to Now: "reload the page" has
// to be one click from where the person is.
function intentRefusal(
  page: Pick<RequestContext, "nonce" | "deps" | "role">,
  reason: IntentRefusal,
  back: { href: string; label: string },
): ConsoleResponse {
  if (reason === "expired") {
    return messagePage(
      page,
      400,
      "This form has expired",
      "Reload the page and try again. Forms are valid for ten minutes.",
      back,
    );
  }
  if (reason === "other_key") {
    return messagePage(
      page,
      400,
      "This form came from another console",
      "This form carries an intent key this console does not hold, so nothing was recorded. Reload the page and submit it again: that issues one this console can check. If it happens again, the console's replicas are not reading one intent key and runbooks/R-console-edge.md says how to tell.",
      back,
    );
  }
  return messagePage(
    page,
    400,
    "This form was not accepted",
    reason === "mismatch"
      ? "This form's intent token was not issued for this form and this sign-in, so nothing was recorded. Open the page again and submit the form from it."
      : "This form did not carry an intent token this console issued, so nothing was recorded. Open the page again and submit the form from it.",
    back,
  );
}

// The Cases count, status badge and attack strip share the same live read.
function liveChrome(read: LiveRead): LiveChrome | undefined {
  if (read.kind === "none") return undefined;
  if (read.kind === "unread") return { kind: "unread", needsYou: 0, openCases: 0, attack: null };
  const s = read.snap;
  const active = s.cases.filter((c) => c.status === "active_attack");
  const worst = active[0];
  return {
    kind: "ok",
    needsYou: needsShown(s).length,
    openCases: investigatingCases(s).length,
    contained: s.cases.filter((c) => c.status === "contained").length,
    attack:
      worst === undefined
        ? null
        : { caseId: worst.case_id, headline: sentenceText(caseHeadline(worst)), count: active.length },
  };
}

const previousRailHealth = new WeakMap<ConsoleDeps["store"], NonNullable<ReturnType<typeof validHealth>>>();

// This request's chrome for a shell page: the sign-out link where the provider has one, and the setup banner while the
// board says setup is open. A board that cannot be read shows no banner; a page that needs the board says so itself.
async function pageChrome(
  deps: ConsoleDeps,
  now: Date,
  before: boolean,
  readForChrome: () => Promise<LiveRead>,
  readFold: () => Promise<FoldState | null>,
  showScanRead: boolean,
  pagePath: string,
  context?: RequestContext,
): Promise<{ readonly chrome: PageChrome; readonly board: DashboardInput | null; readonly boardFailed: boolean }> {
  const signOut = signOutLocation(deps.config.config.console) !== null;
  const snapshot = context && !before ? await currentChecks(context).catch(() => null) : null;
  const checks = snapshot?.panel;
  const [read, health, live, modelFold] = await Promise.all([
    readLicense({ deps }),
    snapshot ? snapshot.read : readHealth({ deps }),
    readForChrome().then(liveChrome),
    deps.config.installedScanner ? readFold() : Promise.resolve(null),
  ]);
  const rulesOnly = deps.config.installedScanner === true && !installedInvestigationLanes(modelFold);
  // Before the first signature the license banner and the Unknown pill would be noise: say where the install is.
  const noLicenceYet = before && read?.status.state === "unlicensed";
  const valid = validHealth(health);
  // The run list can confirm a start independently of a failed verdict read.
  const stage =
    snapshot?.stage ??
    (health === HEALTH_NONE || (showScanRead && valid === null) ? await firstScanStage(deps, now.getTime()) : null);
  const firstScan = health === HEALTH_NONE && stage?.kind === "before";
  const running = stage?.kind === "running" ? stage.since : null;
  const nextFull = firstScan ? (await liveStatus({ deps, now }, null).catch(() => null))?.nextAt : null;
  if (valid !== null) previousRailHealth.set(displayReadOwner(deps.store), valid);
  else if (health === HEALTH_NONE) previousRailHealth.delete(displayReadOwner(deps.store));
  const earlier =
    health !== HEALTH_NONE && valid === null ? previousRailHealth.get(displayReadOwner(deps.store)) : undefined;
  const delivery =
    valid === null || valid.full.verdict === "healthy"
      ? null
      : (snapshot?.delivery ?? (await readAlertDelivery({ deps })));
  const healthIs = healthChrome(
    health === HEALTH_NONE && !firstScan && running === null ? null : health,
    now.getTime(),
    nextFull ?? null,
    running,
    delivery,
  );
  const runListHeadline = stage?.kind === "failed" ? failedListingWords(stage) : undefined;
  const healthShown = displayReadFailureShown("health");
  const failure = healthShown
    ? undefined
    : takeDisplayReadFailure(
        "health",
        health instanceof VerdictReadError ? (cause) => readFailures.health(cause, healthIs.healthHeadline) : undefined,
      );
  const history =
    earlier === undefined
      ? ""
      : `Last confirmed verdict: ${earlier.full.verdict} at ${dateTimeWords(Date.parse(earlier.full.as_of))}.`;
  const healthFailure =
    valid !== null || health === HEALTH_NONE
      ? ""
      : healthShown
        ? history
        : `${failure ?? healthIs.healthHeadline} Last attempt at ${dateTimeWords(now.getTime())}. ${history}`.trim();
  const runNote =
    runListHeadline !== undefined
      ? `${escHtml(runListHeadline)} <a href="/runs">Retry run list</a>`
      : healthFailure !== "" && running !== null
        ? escHtml(`${START_WORDS.rail(dateTimeWords(Date.parse(running)))}.`)
        : "";
  const railHealth: Pick<PageChrome, "healthPill" | "healthHeadline" | "healthHeadlineHtml" | "healthScanHtml"> =
    healthFailure === "" && runNote === "" && !healthShown
      ? stage?.kind === "later" && health === HEALTH_NONE
        ? { ...healthIs, healthHeadline: "No health result has been recorded." }
        : healthIs
      : {
          healthPill: healthIs.healthPill,
          healthHeadlineHtml: [
            healthFailure === ""
              ? ""
              : `${escHtml(healthFailure)} <a href="/install#health">Retry health</a>${failure === undefined ? "" : ` <a href="${escHtml(pagePath)}">Retry this page</a>`}`,
            runNote,
          ]
            .filter(Boolean)
            .join(" "),
        };
  const license = {
    licensePill: noLicenceYet ? licensePillBefore() : licensePill(read),
    licenseBanner: noLicenceYet ? "" : licenseBanner(read),
    ...(before ? { beforeSetup: true } : {}),
    // Only a health that was never read is "not set up"; a read that came back unknown keeps its own headline.
    ...(before && (health === null || health === HEALTH_NONE)
      ? { healthPill: setupPill(), healthHeadline: SETUP_HEADLINE }
      : railHealth),
    ...(live === undefined ? {} : { live }),
    ...(deps.config.installedScanner ? { noModel: rulesOnly, installedScanner: rulesOnly } : {}),
  };
  const { board, failed: boardFailed } = snapshot?.board ?? (await displayBoard({ deps, now }, false));
  // A critical problem open from the last scan keeps the chip off quiet on every page, as Home's sentence does.
  const critical =
    board?.findings?.some(
      (finding) => finding.severity === "critical" && finding.parked === undefined && isOpen(finding),
    ) === true;
  return {
    chrome: {
      signOut,
      setupOpenSince: board?.setup_open_since ?? null,
      now,
      ...license,
      ...(checks?.line ? { selfChecks: checks.line } : {}),
      checkGrade: snapshot?.grade ?? null,
      ...(snapshot?.grade && checks?.line && snapshot.grade !== pillState(health)
        ? {
            healthPill: healthPill(snapshot.grade, snapshot.anchor),
            healthHeadlineHtml:
              healthFailure || runNote || valid?.full.headline !== "healthy"
                ? (railHealth.healthHeadlineHtml ?? "")
                : "",
            healthHeadline: checks.line,
          }
        : {}),
      ...(critical ? { held: true } : {}),
    },
    board,
    boardFailed,
  };
}

export async function handleConsoleRequest(
  raw: RawRequest,
  deps: ConsoleDeps,
  routes: readonly Route[] = ROUTES,
): Promise<RawResponse> {
  const response = await handleRequest(raw, deps, routes);
  if (!response.body || !response.headers["content-type"]?.startsWith("text/html")) return response;
  const body = markTestHtml(response.body);
  if (body === response.body) return response;
  return { ...response, body, headers: { ...response.headers, "content-length": String(Buffer.byteLength(body)) } };
}

async function handleRequest(
  raw: RawRequest,
  deps: ConsoleDeps,
  routes: readonly Route[] = ROUTES,
): Promise<RawResponse> {
  const nonce = newNonce();
  // Random, so it names nothing: the same id is on the answer and on every line this request writes.
  const requestId = randomBytes(16).toString("hex");
  const request_id = logId("trace_id", requestId);
  const now = deps.clock();
  const started = Date.now();
  const cfg = deps.config.config.console;
  const headerOptions = consoleHeaderOptions(cfg);
  const bare = (status: number): RawResponse => ({
    status,
    headers: { ...securityHeaders(nonce, headerOptions), [REQUEST_ID_HEADER]: requestId, "content-length": "0" },
    body: "",
  });

  let caseReadResult: Promise<LiveRead> | undefined;
  const readForCase = () => (caseReadResult ??= readLive({ deps: routeContext?.deps ?? deps }));
  let foldResult: Promise<FoldState | null> | undefined;
  const readFoldOnce = () =>
    (foldResult ??= (async () => {
      try {
        const fold = (routeContext?.deps ?? deps).authority?.fold;
        return typeof fold === "function" ? await fold() : null;
      } catch {
        return null;
      }
    })());
  let chrome: Promise<{
    readonly chrome: PageChrome;
    readonly board: DashboardInput | null;
    readonly boardFailed: boolean;
  }> | null = null;
  let routeContext: RequestContext | undefined;
  let routeTemplate: string | undefined;
  let queryNoticeHtml: string | undefined;
  let signOutIntent: string | undefined;
  let before: Promise<boolean> | undefined;
  const setupPending = () =>
    (before ??=
      raw.method.toUpperCase() === "GET"
        ? readFoldOnce().then((s) => s !== null && s.status === "awaiting_genesis" && s.degraded === null)
        : beforeFirstSignature(deps));
  const finish = async (res: ConsoleResponse, publicAsset = false): Promise<RawResponse> => {
    const signOut = isSignOut(res, cfg);
    if (res.clearCookies !== undefined && !signOut) return bare(500);
    const headers = securityHeaders(nonce, headerOptions);
    // An asset is cached and shared, so it belongs to no one request.
    if (!publicAsset) headers[REQUEST_ID_HEADER] = requestId;
    if (res.status === 303) {
      if (res.location === undefined || !(signOut || isSameOriginPath(res.location))) return bare(500);
      headers.location = res.location;
    }
    // A moved address: a same-origin path, never the sign-out page.
    if (res.status === 301) {
      if (res.location === undefined || signOut || !isSameOriginPath(res.location)) return bare(500);
      headers.location = res.location;
    }
    if (publicAsset && res.cacheControl !== undefined) headers["cache-control"] = res.cacheControl;
    if (res.etag !== undefined) headers.etag = res.etag;
    // Bytes carry no charset and no chrome: they are a font, and they go out exactly as they were pinned.
    if (res.bytes !== undefined) {
      if (res.contentType !== undefined) headers["content-type"] = res.contentType;
      headers["content-length"] = String(res.bytes.length);
      return { status: res.status, headers, body: "", bytes: res.bytes };
    }
    if (res.contentType !== undefined) headers["content-type"] = `${res.contentType}; charset=utf-8`;
    // A download names its file from the route's fixed list; anything else is no download.
    if (res.download !== undefined && /^[a-z0-9-]{1,64}\.(?:csv|json)$/.test(res.download)) {
      headers["content-disposition"] = `attachment; filename="${res.download}"`;
    }
    if (res.truncatedNote !== undefined && /^[\x20-\x7e]{1,240}$/.test(res.truncatedNote)) {
      headers["x-warden-truncated"] = res.truncatedNote;
    }
    if (res.allow !== undefined && /^(?:GET|POST|HEAD)(?:,\s*(?:GET|POST|HEAD))*$/.test(res.allow)) {
      headers.allow = res.allow;
    }
    let body = res.body;
    if (res.contentType === "text/html" && body.includes(CHROME_SLOT)) {
      chrome ??= pageChrome(
        routeContext?.deps ?? deps,
        now,
        await setupPending(),
        readForCase,
        readFoldOnce,
        raw.method.toUpperCase() === "GET",
        `${routeContext?.req.path ?? "/"}${routeContext === undefined || routeContext.req.query.size === 0 ? "" : `?${routeContext.req.query.toString()}`}`,
        routeContext,
      );
      const { chrome: filled, board: chromeBoard, boardFailed: chromeBoardFailed } = await chrome;
      const fold = routeContext !== undefined && !filled.beforeSetup ? await readFoldOnce() : null;
      const deployment =
        routeContext !== undefined && !filled.beforeSetup ? await deploymentOf(routeContext, fold) : null;
      const defendAttention = deployment !== null && deploymentNeedsAttention(deployment);
      const verdictHtml =
        routeContext !== undefined &&
        !filled.beforeSetup &&
        res.status === 200 &&
        !body.includes('data-verdict-label="')
          ? shellVerdictStrip(
              await stateOrUnknown(routeContext, {
                fold,
                deployment,
                board: chromeBoard,
                boardFailed: chromeBoardFailed,
              }),
              routeContext.req.path === "/cases",
            )
          : undefined;
      const stepLeftHtml =
        routeContext !== undefined &&
        filled.beforeSetup === true &&
        res.status === 200 &&
        routeContext.req.path === "/install"
          ? await stepLeft(routeContext)
          : "";
      const held = res.railQuiet === undefined ? filled.held : !res.railQuiet;
      const gap = routeContext && operatingGap(routeContext);
      body = fillChrome(body, {
        ...filled,
        ...(signOutIntent === undefined ? {} : { signOutIntent }),
        ...(gap && filled.healthPill === healthPill(STATUS_WORDS.ok)
          ? { healthPill: healthPill(gap), healthHeadlineHtml: "" }
          : {}),
        ...(res.hideSetupBanner === true ? { setupOpenSince: null } : {}),
        ...(verdictHtml === undefined ? {} : { verdictHtml }),
        stepLeftHtml,
        held: held === true,
        defendAttention,
        // A board from an older release can lack its sources: the page then leaves the line out.
        ...(chromeBoard?.footer ? { footer: footerOf(chromeBoard) } : {}),
      });
    }
    if (res.contentType === "text/html" && res.status === 200) {
      if (routeContext?.role === "viewer") body = viewerControls(body);
      if (saysNoEvent(body)) {
        const live = await readForCase();
        if (live.kind === "ok") body = caseEventInPlace(body, live.snap.now.last_event_at, now.getTime());
      }
    }
    if (
      res.contentType === "text/html" &&
      routeContext &&
      (body.includes("<!--warden:command-scope-->") || body.includes("<!--warden:command-caption-->"))
    ) {
      const state = await readFoldOnce();
      const where = [deps.config.config.instance_id, state?.install?.hub_account_id, state?.genesis?.hub?.home_region]
        .filter(Boolean)
        .join(" · ");
      const caption = [
        `Install ${deps.config.config.instance_id}`,
        state?.install?.hub_account_id && `Account ${state.install.hub_account_id}`,
        state?.genesis?.hub?.home_region && `Region ${state.genesis.hub.home_region}`,
      ]
        .filter(Boolean)
        .join(" · ");
      body = body
        .replaceAll("<!--warden:command-scope-->", () => ` · ${escHtml(where)}`)
        .replaceAll("<!--warden:command-caption-->", () => ` · ${escHtml(caption)}`);
    }
    if (res.contentType === "text/html" && routeContext !== undefined) {
      const { path, query } = routeContext.req;
      // Mark up only the fenced body of an escaped estate name, including on partial page refreshes.
      // The code element retains its confusable notes and bidi isolation. Both marks survive copy and paste.
      body = body.replace(
        /(<code class="estate-name" translate="no"(?: title="[^"]*")?>)‹([^<]*)›<\/code>/gu,
        '$1<span class="nm"><span class="nm-q">‹</span>$2<span class="nm-q">›</span></span></code>',
      );
      body = showDisplayReadFailures(body, query.size === 0 ? path : `${path}?${query.toString()}`);
      if (routeContext.req.method === "GET" && res.status === 200 && routeTemplate !== undefined) {
        body = injectQueryNotice(body, query, routeTemplate, path, queryNoticeHtml);
      }
    }
    if (res.contentType === "text/html" && routeContext?.listingNotes?.size) {
      const notes = [...routeContext.listingNotes].map((note) => `<p class="warn">${escHtml(note)}</p>`).join("");
      body = body.replace("</main>", () => `${notes}</main>`);
    }
    if (
      res.contentType === "text/html" &&
      deps.config.installedScanner &&
      (await chrome)?.chrome.installedScanner !== false
    )
      body = installedPageTitle(body);
    headers["content-length"] = String(Buffer.byteLength(body));
    if (signOut) headers["clear-site-data"] = '"cookies"';
    return signOut
      ? { status: res.status, headers, body, setCookie: SIGN_OUT_COOKIES }
      : { status: res.status, headers, body };
  };

  // 1. The load balancer forwards the public hostname.
  const hostname = cfg.hostname ?? null;
  if (hostname === null || (single(raw.headers, "host") ?? "").toLowerCase() !== hostname) return bare(421);
  // 2.
  const method = raw.method.toUpperCase();
  if (method !== "GET" && method !== "POST") {
    return await finish({
      ...standaloneErrorPage(
        nonce,
        405,
        "Not allowed",
        "Nothing was sent: this page does not accept that kind of request. Open the page from the console instead.",
      ),
      allow: "GET, POST",
    });
  }
  let url: URL;
  try {
    url = new URL(raw.url, `https://${hostname}`);
  } catch {
    return await finish(
      standaloneErrorPage(
        nonce,
        400,
        "Bad request",
        "This address is not valid, so nothing was opened. Return to Home.",
      ),
    );
  }
  if (url.origin !== `https://${hostname}` || raw.url.length > 2048) {
    return await finish(
      standaloneErrorPage(
        nonce,
        400,
        "Bad request",
        raw.url.length > 2048
          ? "This address is longer than the console accepts, so nothing was opened. Return to Home or shorten the filters."
          : "This address is not valid, so nothing was opened. Return to Home.",
      ),
    );
  }

  // 2a. The stylesheet, answered before anything is verified.
  if (method === "GET" && url.pathname === CONSOLE_CSS_PATH) return await finish(css(CONSOLE_STYLESHEET), true);
  // 2b.
  const face = method === "GET" ? fontForPath(url.pathname) : undefined;
  if (face !== undefined) {
    const bytes = fontBytes(face);
    return bytes === null
      ? await finish(standaloneErrorPage(nonce, 404, "Page not found.", "The link may be old or mistyped."))
      : await finish(font(bytes), true);
  }
  // 2c. Public GET pages (e.g. /sign-in-help), served before identity verification with no session chrome.
  if (method === "GET") {
    for (const r of routes) {
      if (r.public !== true || r.method !== "GET") continue;
      const m = r.pattern.exec(url.pathname);
      if (m === null) continue;
      return await finish(
        await r.handle({
          req: { method: "GET", path: url.pathname, query: url.searchParams, headers: raw.headers, form: null },
          identity: { email: "", key: "" },
          role: "viewer",
          nonce,
          now,
          deps,
          params: { ...(m.groups ?? {}) },
        }),
      );
    }
  }

  // 3. The verifier sees the raw value of its one header and nothing else of the request.
  const verdict = await deps.identity.verify(raw.headers[deps.identity.header], now.getTime());
  if (!verdict.ok) {
    deps.log.warn("console.request.unverified", { reason: verdict.reason, method, request_id });
    // A page, not a blank screen. The 503 is the one that matters: it means this console cannot reach the service that
    // verifies a sign-in, which a person arriving at their own console cannot tell from bad DNS or a dead pod.
    return await finish(
      verdict.status === 503
        ? noticePage(nonce, 503, "Warden cannot check your sign-in", [
            "Warden cannot reach the service that verifies your sign-in. This is a Warden configuration problem, not yours.",
            'Nothing you did caused it and nothing was recorded. The person who runs Warden should follow "a signed-in request answers 503" in the console-edge runbook (runbooks/R-console-edge.md in the Warden repository).',
          ])
        : method === "POST" && url.pathname === "/genesis/draft"
          ? standaloneErrorPage(nonce, 401, "Your sign-in ended", REFUSAL_WORDS.signed_out, {
              href: "/genesis",
              label: "Sign in again",
            })
          : noticePage(nonce, 401, method === "POST" ? "Your sign-in ended" : "Your sign-in could not be verified", [
              method === "POST"
                ? "Your sign-in ended while this was being sent, so nothing was recorded. Sign in again."
                : "Your sign-in could not be verified. Sign in again.",
              "If a fresh sign-in lands here too, this console is being handed a token it cannot check, and the console-edge runbook (runbooks/R-console-edge.md in the Warden repository) covers the sign-in the console endpoint stack sets up.",
            ]),
    );
  }
  const identity = verdict.identity;
  // 4.
  const door = await doorFor(peopleOf(deps), identity, now.getTime());
  const role = door.role;
  // A degraded fold says why on every request line: its closed cause and the three commitment prints.
  const degraded: RequestExtra =
    door.degraded_cause === undefined
      ? {}
      : {
          role_why: role === null ? "unreadable" : "founder_fallback",
          degraded_cause: closedMember(FOLD_DEGRADED_CAUSES, door.degraded_cause),
          live_sha256: door.live == null ? null : logId("commitment_print", door.live),
          genesis_sha256: door.genesis == null ? null : logId("commitment_print", door.genesis),
          snapshot_sha256: door.snapshot == null ? null : logId("commitment_print", door.snapshot),
        };
  // The identity is logged by its key alone, as its hash: never the e-mail, a token, a cookie or a header's value.
  // A failure is an error; a poll that answered is debug, since every open page asks every few seconds; the rest info.
  const log = (status: number, template: RequestTemplate, extra: RequestExtra = {}) => {
    const line = {
      sub: untrusted(identity.key),
      role: role ?? "none",
      method,
      ...templateFields(template),
      status,
      ms: Date.now() - started,
      request_id,
      ...degraded,
      ...extra,
    } as const;
    if (status >= 500) deps.log.error("console.request", { ...line });
    else if (status < 400 && method === "GET" && POLLED.has(template)) deps.log.debug("console.request", { ...line });
    else deps.log.info("console.request", { ...line });
  };

  if (role === null) {
    if (door.why === "unreadable") {
      log(503, "(roster)");
      return await finish(noticePage(nonce, 503, ROSTER_UNREADABLE.title, ROSTER_UNREADABLE.lines));
    }
    log(403, "(unlisted)");
    if (door.why === "waiting") {
      const when = dateTimeWords(viewerReadsFrom(door.from_ms));
      return await finish(noticePage(nonce, 403, VIEWER_WAITING.title, VIEWER_WAITING.lines(identity.email, when)));
    }
    return await finish(noticePage(nonce, 403, NOT_INVITED.title, NOT_INVITED.lines(identity.email)));
  }
  // 5.
  const path = url.pathname;
  signOutIntent = deps.intents.issue(identity.key, SIGN_OUT_FORM, now.getTime());
  const narrativeOff = door.narrativeOff === true || door.degraded_cause !== undefined;
  const standalone = method === "POST" && (path === "/chat" || path === "/api/chat");
  const page = { nonce, deps, role, standalone };
  const oversized = async () => {
    log(413, "(body)");
    return await finish(
      messagePage(
        page,
        413,
        "That was too large",
        "The form you sent is larger than the console accepts, so nothing was recorded. Shorten the note or the overlay and submit it again.",
        backOf({ deps, req: { headers: raw.headers } }),
      ),
    );
  };
  const formCap = formBytesFor(routes, method, path);
  const bodyTooLarge = raw.body === null || Buffer.byteLength(raw.body, "utf8") > formCap;
  if (!standalone && bodyTooLarge) return oversized();
  let matched: { route: Route; params: Record<string, string> } | null = null;
  let otherMethod = false;
  const allowedMethods = new Set<string>();
  for (const r of routes) {
    const m = r.pattern.exec(path);
    if (m === null) continue;
    if (r.method !== method) {
      otherMethod = true;
      allowedMethods.add(r.method);
      continue;
    }
    matched = { route: r, params: { ...(m.groups ?? {}) } };
    break;
  }
  if (matched === null) {
    const status = otherMethod ? 405 : 404;
    log(status, "(unmatched)");
    const pageResp =
      status === 404
        ? notFoundPage(page)
        : messagePage(
            page,
            status,
            "Not allowed",
            "Nothing was sent: this page does not accept that kind of request. Open the page from the console instead.",
          );
    return await finish(
      status === 405 && allowedMethods.size > 0
        ? { ...pageResp, allow: [...allowedMethods].sort().join(", ") }
        : pageResp,
    );
  }
  const { route, params } = matched;
  if (ROLE_RANK[role] < ROLE_RANK[route.role]) {
    log(403, route.template);
    return await finish(messagePage(page, 403, KEEPERS_ONLY.title, KEEPERS_ONLY.text));
  }

  if (raw.body === null || Buffer.byteLength(raw.body, "utf8") > formCap) return oversized();
  let form: URLSearchParams | null = null;
  if (method === "POST") {
    // 7.
    const from = route.origin ?? "console";
    if (!originAccepted(raw.headers, from, cfg)) {
      log(403, route.template, { origin: "refused", fetch_site: fetchSiteOf(raw.headers) });
      return await finish(originRefusal(page, route, params, from, cfg));
    }
    // 8.
    form = parseForm(raw.body, single(raw.headers, "content-type"));
    if (form === null) {
      log(415, route.template);
      return await finish(
        messagePage(
          page,
          415,
          "That form was not accepted",
          "The console takes a form as application/x-www-form-urlencoded and nothing else, so nothing was recorded. Open the page again and submit the form from it.",
          backOf({ deps, req: { headers: raw.headers } }),
        ),
      );
    }
    const formId = formIdOf(route, params, form);
    if (formId === undefined) {
      deps.log.error("console.route.unformed", { path: logId("route", route.template), request_id });
      return bare(500);
    }
    // A field sent twice counts as absent, so anything but one value is handed on as no token at all.
    const sent = form.getAll("intent");
    const check = deps.intents.check(sent.length === 1 ? sent[0] : undefined, identity.key, formId, now.getTime());
    if (!check.ok) {
      // Enough to tell the two causes apart afterwards: why it was refused, the key this pod holds, the key the form
      // was issued under where the token carried one, and what the browser said about where it came from.
      log(400, route.template, {
        intent: check.reason,
        intent_key: logId("key_id", deps.intents.keyId),
        intent_issued_key: check.issuedKeyId === null ? null : logId("key_id", check.issuedKeyId),
        fetch_site: fetchSiteOf(raw.headers),
      });
      // A decide form's intent is the signer's hand-off, which a reload cannot renew: those answers say to draft again.
      const target = decideTargetOf(formId);
      return await finish(
        target !== null
          ? renderRefusal(
              page,
              target,
              check.reason === "other_key" ? otherKeyReply(target) : lateReply(target),
              "decide",
            )
          : intentRefusal(page, check.reason, backOf({ deps, req: { headers: raw.headers } })),
      );
    }
  }

  // 9.
  const cleanedQuery =
    method === "GET"
      ? cleanRouteQuery(url.searchParams, route.template, path)
      : { clean: url.searchParams, noticeHtml: "" };
  queryNoticeHtml = cleanedQuery.noticeHtml;
  const ctx: RequestContext = {
    listingNotes: new Set(),
    ...(method === "GET" && route.template === "/c/:case_id" ? { readForCase } : {}),
    narrativeOff,
    req: { method, path, query: cleanedQuery.clean, headers: raw.headers, form },
    identity,
    role,
    nonce,
    now,
    deps,
    params,
  };
  const answer = async (pageDeps: ConsoleDeps): Promise<RawResponse> => {
    const pageCtx = { ...ctx, deps: pageDeps };
    routeContext = pageCtx;
    routeTemplate = route.template;
    try {
      // Setup, recovery and install diagnostics remain reachable. Every other address shows the one step that is left:
      // findings and cases name resources, and nobody has proved to be the owner yet.
      const setupRead =
        method === "GET" &&
        /^(?:\/(?:genesis|onboarding|recover|install|setup|health|release|footprint|uninstall|live\.json|api\/status)$|\/genesis\/(?:review|draft)$)/.test(
          path,
        );
      const setupWrite =
        method === "POST" &&
        /^(?:\/signout|\/genesis\/(?:draft|review)|\/authority\/genesis\/decide|\/install\/check\/[^/]+)$/.test(path);
      if (!setupRead && !setupWrite && (await setupPending())) {
        const status = method === "POST" ? 409 : 200;
        const left = await beforeSignaturePage(pageCtx, liveChrome(await readForCase())?.openCases ?? 0);
        log(status, route.template);
        return await finish(
          html(
            status,
            shell({
              nonce,
              instance: deps.config.config.instance_id,
              role,
              title: "Finish setup",
              active: null,
              setupOnly: true,
              ...left,
            }),
          ),
        );
      }
      const res = await route.handle(pageCtx);
      log(res.status, route.template);
      return await finish(res);
    } catch (e) {
      deps.log.error("console.route.failed", {
        path: logId("route", route.template),
        request_id,
        error: errorInfo(e),
      });
      log(500, route.template);
      return await finish(
        messagePage(
          page,
          500,
          "Something went wrong",
          "The console could not complete this request. Nothing was recorded.",
        ),
      );
    }
  };
  return answering.run({ request_id, path: logId("route", route.template) }, () =>
    withDisplayReads(deps, method, route.template, answer),
  );
}

async function readBody(req: IncomingMessage, cap: number): Promise<string | null> {
  const declared = req.headers["content-length"];
  if (typeof declared === "string" && /^\d+$/.test(declared) && Number(declared) > cap) {
    req.pause();
    return null;
  }
  let size = 0;
  const chunks: Buffer[] = [];
  for await (const chunk of req) {
    const b = chunk as Buffer;
    size += b.length;
    if (size > cap) {
      req.pause();
      return null;
    }
    chunks.push(b);
  }
  return Buffer.concat(chunks).toString("utf8");
}

function gzipped(body: Buffer): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    gzip(body, (err, out) => (err === null ? resolve(out) : reject(err)));
  });
}

// Compression happens here rather than inside handleConsoleRequest because it is a property of the wire and not of the
// answer: every other caller of handleConsoleRequest, the tests included, reads res.body as the text the console meant
// to say.
async function onWire(
  out: RawResponse,
  acceptEncoding: string | string[] | undefined,
): Promise<{ headers: Record<string, string>; body: string | Buffer }> {
  // A font is already compressed and its length is already set.
  if (out.bytes !== undefined) return { headers: out.headers, body: Buffer.from(out.bytes) };
  const type = out.headers["content-type"];
  const raw = Buffer.from(out.body, "utf8");
  if (type === undefined || raw.length === 0) return { headers: out.headers, body: out.body };
  const headers = { ...out.headers, vary: "accept-encoding" };
  if (!shouldCompress(type, raw.length, acceptEncoding)) return { headers, body: out.body };
  const packed = await gzipped(raw);
  return {
    headers: { ...headers, "content-encoding": "gzip", "content-length": String(packed.length) },
    body: packed,
  };
}

export function createConsoleServer(deps: ConsoleDeps, routes: readonly Route[] = ROUTES): Server {
  const errorHeaders = () => securityHeaders(newNonce(), consoleHeaderOptions(deps.config.config.console));
  // HTTP can reject a missing Host or an unsupported Expect before calling the request listener.
  class ConsoleResponseWriter extends ServerResponse {
    constructor(req: IncomingMessage) {
      super(req);
      if (req.headers.host === undefined || req.headers.expect !== undefined) {
        for (const [name, value] of Object.entries(errorHeaders())) this.setHeader(name, value);
      }
    }
  }
  // Node 22 times headers from a new connection and again from each request's first byte, never while idle between two.
  const options = { requestTimeout: 30_000, headersTimeout: 15_000, ServerResponse: ConsoleResponseWriter };
  const server = createServer(options, (req, res) => {
    void (async () => {
      let requestPath = "/";
      try {
        requestPath = new URL(req.url ?? "/", "https://console.invalid").pathname;
      } catch {
        requestPath = "/";
      }
      const body = await readBody(req, formBytesFor(routes, req.method ?? "GET", requestPath));
      const out = await handleConsoleRequest(
        { method: req.method ?? "GET", url: req.url ?? "/", headers: req.headers, body },
        deps,
        routes,
      );
      const wire = await onWire(out, req.headers["accept-encoding"]);
      // A stopping console ends each connection with the answer it owes: kept alive, it would hold the process open for
      // keepAliveTimeout.
      const headers = body === null || !server.listening ? { ...wire.headers, connection: "close" } : wire.headers;
      if (body === null) {
        res.once("finish", () => {
          req.socket?.end();
        });
      }
      res.writeHead(
        out.status,
        out.setCookie === undefined ? headers : { ...headers, "set-cookie": [...out.setCookie] },
      );
      res.end(wire.body);
    })().catch((e: unknown) => {
      deps.log.error("console.request.crashed", { error: errorInfo(e) });
      if (!res.headersSent) {
        res.writeHead(500, { ...errorHeaders(), ...(server.listening ? {} : { connection: "close" }) });
      }
      res.end();
    });
  });
  // Parser failures have no response object. Never append an error to a response already on the wire.
  server.on("clientError", (error, socket) => {
    if (socket.writable && "bytesWritten" in socket && socket.bytesWritten === 0) {
      const code = "code" in error ? error.code : undefined;
      const status =
        code === "HPE_HEADER_OVERFLOW"
          ? 431
          : code === "HPE_CHUNK_EXTENSIONS_OVERFLOW"
            ? 413
            : code === "ERR_HTTP_REQUEST_TIMEOUT"
              ? 408
              : 400;
      const headers = Object.entries(errorHeaders()).map(([name, value]) => `${name}: ${value}`);
      socket.write(
        [
          `HTTP/1.1 ${status} ${STATUS_CODES[status]}`,
          ...headers,
          "Connection: close",
          "Content-Length: 0",
          "",
          "",
        ].join("\r\n"),
      );
    }
    socket.destroy();
  });
  // Longer than the load balancer keeps an idle connection (idle_timeout, 90 s, in wardensec-edge.yaml), so the load
  // balancer always hangs up first. The other way round, a request it sends as the console hangs up becomes a 502.
  server.keepAliveTimeout = 95_000;
  return server;
}
