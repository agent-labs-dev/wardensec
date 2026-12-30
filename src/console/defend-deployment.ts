import { defendConfig, defendPending } from "../authority/kernel/defend-on.js";
import type { FoldState } from "../authority/kernel/fold.js";
import { entitlementsOf } from "../authority/kernel/licstate.js";
import {
  type DefendDeployment,
  defendDeployRemedy,
  isDefendNetworkLimit,
  PROTECTED_LIST_REMEDY,
} from "../gate/defend-deployment.js";
import { defendEvidenceUnavailable } from "../install/defend-plan-request.js";
import { statePrefix } from "../model/manifest.js";
import { escHtml } from "../render/html-escape.js";
import type { StateStore } from "../state/s3.js";
import {
  HEARTBEAT_MAX_BYTES,
  HEARTBEAT_REL,
  HEARTBEAT_STALE_S,
  heartbeatBytes,
  isHeartbeat,
} from "../verifier/heartbeat.js";
import { noticeBox } from "./components.js";
import type { ConsoleDeploymentEvidence } from "./deployment-evidence.js";
import { captureRead, type ReadCause, type ReadResult, readCauseOf } from "./model/read-model.js";
import {
  administratorTerminalSession,
  OPERATOR_SESSION,
  type TerminalCommand,
  terminalCommand,
} from "./terminal-command.js";
import type { ConsoleDeps, RequestContext } from "./types.js";
import { DEFEND_DEPLOYMENT_WORDS } from "./words/defend-page.js";
import { dateTimeWords } from "./words/when.js";

const MAX_STACK_READ_AGE_MS = 20 * 60_000;

export type DefendDeploymentState = "not_deployed" | "deploying" | "running" | "read_failed";

export interface ObservedDefendLastKnown {
  readonly state: DefendDeploymentState;
  readonly readAt: string;
}

export interface ObservedDefend {
  readonly kind: "read_failed" | "absent" | "requested" | "refused" | "partial" | "verifying" | "active";
  readonly state?: DefendDeploymentState;
  readonly at: number;
  readonly source?: string;
  readonly readAt?: string;
  readonly words: string;
  readonly stacks?: DefendDeployment["stacks"];
  readonly issue?: string;
  /** The protected list is too long to deploy: Limits, where it is shortened, stays open whatever the state. */
  readonly listTooLong?: true;
  /** What the install service told about a Defend that is running: shown beside the state, never in place of it. */
  readonly notices?: readonly string[];
  readonly heartbeat?: number;
  readonly next?: TerminalCommand;
  readonly readCause?: ReadCause;
  readonly lastKnown?: ObservedDefendLastKnown;
  /** Read from the signed record and deployment evidence only: no CloudFormation reading stands behind it. */
  readonly journal?: true;
  /** True when `readAt` comes from a persisted Defend observation (`at_ms`) rather than request time. */
  readonly observedReadAt?: true;
}

export function defendStateOf(s: ObservedDefend): DefendDeploymentState {
  if (s.state !== undefined) return s.state;
  if (s.kind === "active") return "running";
  if (s.kind === "absent" || s.kind === "requested") return "not_deployed";
  if (s.kind === "read_failed") return "read_failed";
  return "deploying";
}

export interface ObservedDefendReadMeta {
  readonly result?: ReadResult<DefendDeployment>;
  readonly lastKnown?: ObservedDefendLastKnown;
}

function hasDefendAttempt(state: FoldState | null): boolean {
  if (state === null || state.degraded !== null) return true;
  if (defendConfig(state) !== null) return true;
  if (state.defend?.off_by != null) return true;
  return (
    Array.isArray(state.decisions) &&
    state.decisions.some((d) => d.kind === "defend.enable" || d.kind === "defend.disable")
  );
}

function isDefendLicensed(state: FoldState | null): boolean {
  if (state === null) return false;
  if (state.license !== undefined) return entitlementsOf(state.license).defend;
  const pending = defendPending(state);
  return pending.some((p) => p.path === "readback") && !pending.some((p) => p.path === "licence");
}

function formatLastKnown(
  lastKnown?: ObservedDefendLastKnown,
): { readonly state: string; readonly at: string } | undefined {
  if (lastKnown === undefined) return undefined;
  const ms = Date.parse(lastKnown.readAt);
  return { state: lastKnown.state, at: Number.isFinite(ms) ? dateTimeWords(ms) : lastKnown.readAt };
}

export async function observedDefend(
  state: FoldState | null,
  read: DefendDeployment | null,
  heartbeat: (release?: string) => Promise<number | null>,
  now: number,
  verify?: (approval: string, staged?: boolean) => Promise<ConsoleDeploymentEvidence>,
  readMeta?: ObservedDefendReadMeta,
): Promise<ObservedDefend> {
  const source = readMeta?.result?.source ?? "defendDeployment";
  const readAt = readMeta?.result?.readAt ?? new Date(now).toISOString();
  const lastKnown = readMeta?.lastKnown;
  const baseProv = { source, readAt };

  const prepared =
    state?.status === "folded" && state.degraded === null && state.defend?.on == null
      ? state.decisions
          .filter((row) => row.status === "applied" && (row.kind === "defend.enable" || row.kind === "defend.disable"))
          .at(-1)
      : undefined;
  if (prepared?.defend_preparation_expires_ms !== undefined) {
    const evidence = await verify?.(prepared.body_sha256, false).catch(() => "unverified");
    if (evidence !== "settled" || read?.stacks === "confirmed") {
      return {
        ...baseProv,
        ...(read?.stacks === "confirmed" ? { stacks: read.stacks } : {}),
        kind: "verifying",
        state: "deploying",
        at: now,
        words: defendEvidenceUnavailable,
        next: ["defend", "readback"],
      };
    }
    const expired = now >= prepared.defend_preparation_expires_ms;
    return {
      ...baseProv,
      kind: "partial",
      state: "deploying",
      at: now,
      words: expired
        ? "The Defend preparation approval expired. Review a fresh plan for the prepared installation."
        : "The Defend network is prepared and Defend is off.",
      next: ["defend", "on"],
    };
  }
  const activation =
    state?.status === "folded" && state.degraded === null && state.defend?.on?.by != null
      ? state.decisions.find(({ body_sha256 }) => body_sha256 === state.defend.on?.by)
      : undefined;
  const expiredActivation =
    activation?.defend_activation_expires_ms !== undefined && now >= activation.defend_activation_expires_ms
      ? activation
      : undefined;
  const expiredEvidence =
    expiredActivation === undefined
      ? undefined
      : await verify?.(expiredActivation.body_sha256).catch(() => "unverified");
  if (expiredActivation !== undefined && expiredEvidence === "partial") {
    return {
      ...baseProv,
      kind: "partial",
      state: "deploying",
      at: now,
      journal: true,
      words:
        "The Defend activation approval expired. Remove Warden, then install it and sign a new Defend deployment plan.",
      next: ["uninstall"],
    };
  }
  if (expiredActivation !== undefined && expiredEvidence !== "settled") {
    return {
      ...baseProv,
      kind: "verifying",
      state: "deploying",
      at: now,
      journal: true,
      words:
        expiredEvidence === "recorded"
          ? "The applier recorded the deployment. Settlement is not verified here."
          : `The activation approval window closed. ${defendEvidenceUnavailable}`,
      next: ["defend", "readback"],
    };
  }
  const makeUnread = (cause: ReadCause = "unavailable", extraWords?: string): ObservedDefend => ({
    ...baseProv,
    kind: "read_failed",
    state: "read_failed",
    at: now,
    readCause: cause,
    ...(lastKnown === undefined ? {} : { lastKnown }),
    words: extraWords ?? DEFEND_DEPLOYMENT_WORDS.read_failed(cause, dateTimeWords(now), formatLastKnown(lastKnown)),
    next: ["defend", "readback"] as const,
  });
  if (readMeta?.result?.kind === "failed") {
    const failed = makeUnread(readMeta.result.cause);
    return hasDefendAttempt(state)
      ? failed
      : {
          ...baseProv,
          kind: "read_failed",
          state: "read_failed",
          at: now,
          readCause: readMeta.result.cause,
          ...(lastKnown === undefined ? {} : { lastKnown }),
          words: DEFEND_DEPLOYMENT_WORDS.read_failed(
            readMeta.result.cause,
            dateTimeWords(now),
            formatLastKnown(lastKnown),
          ),
        };
  }
  if (read === null && !hasDefendAttempt(state)) {
    return {
      ...baseProv,
      kind: "absent",
      state: "not_deployed",
      at: now,
      words: isDefendLicensed(state)
        ? DEFEND_DEPLOYMENT_WORDS.not_deployed_licensed
        : DEFEND_DEPLOYMENT_WORDS.not_deployed_unlicensed,
    };
  }
  if (read === null || !Number.isSafeInteger(read.at_ms) || read.at_ms < 0 || read.at_ms > now) {
    return makeUnread("unavailable");
  }
  if (now - read.at_ms > MAX_STACK_READ_AGE_MS) {
    return makeUnread(
      "unavailable",
      `${DEFEND_DEPLOYMENT_WORDS.read_failed("unavailable", dateTimeWords(now), formatLastKnown(lastKnown))} Defend deployment is not known. The last install service observation was at ${dateTimeWords(read.at_ms)}.`,
    );
  }
  const { at_ms: at, stacks, since_ms: since } = read;
  const obsProv = { source, readAt: new Date(at).toISOString(), observedReadAt: true as const };
  if (state === null || state.degraded !== null) {
    if (stacks === "absent")
      return {
        ...obsProv,
        kind: "absent",
        state: "not_deployed",
        stacks,
        at,
        words: "Defend is not deployed. Signed authority is not known.",
      };
    return makeUnread("unavailable");
  }
  const cfg = defendConfig(state);
  const pending = defendPending(state);
  const licensed = isDefendLicensed(state);
  const wanted = cfg !== null || pending.some((p) => p.path !== "licence");
  const record = cfg?.by ?? (cfg === null ? state.defend.off_by : (state.install?.genesis_hash ?? null));
  const matches = record === read.record && (cfg?.since_ms == null || cfg.since_ms <= at);
  if (wanted && matches && read.issue !== undefined) {
    const { code, detail } = read.issue;
    // The detail names its own way out: nothing is deployed again for it.
    const listTooLong = detail.endsWith(PROTECTED_LIST_REMEDY);
    const readFailed = stacks === "unread" || (code === "GATE_PARAM_NOT_READ" && !isDefendNetworkLimit(detail));
    return {
      ...obsProv,
      kind: readFailed ? "read_failed" : "refused",
      state: readFailed ? "read_failed" : "deploying",
      stacks,
      at,
      ...(listTooLong ? { listTooLong } : {}),
      ...(readFailed ? { readCause: "unavailable" as const } : {}),
      words: readFailed
        ? `${DEFEND_DEPLOYMENT_WORDS.read_failed("unavailable", dateTimeWords(at), formatLastKnown(lastKnown))} A Defend deployment input could not be read. The stack check returned no usable result. Review the deployment in Install.`
        : stacks === "absent"
          ? "Defend is not deployed. The install service refused deployment."
          : "Defend deployment was refused. Deployment is incomplete.",
      issue: listTooLong
        ? `${code}: ${detail}`
        : `${code}: ${detail} ${isDefendNetworkLimit(detail) ? defendDeployRemedy(detail) : DEFEND_DEPLOYMENT_WORDS.stack_retry}`,
      ...(!listTooLong && !isDefendNetworkLimit(detail) && { next: ["defend", "on"] as const }),
    };
  }
  if (stacks === "unread")
    return { ...makeUnread("unavailable"), at, readAt: new Date(at).toISOString(), observedReadAt: true, stacks };
  if (stacks === "absent")
    return wanted
      ? {
          ...obsProv,
          kind: "requested",
          state: "not_deployed",
          stacks,
          at,
          words: `Defend was requested and is not deployed. ${licensed ? DEFEND_DEPLOYMENT_WORDS.not_deployed_licensed : DEFEND_DEPLOYMENT_WORDS.not_deployed_unlicensed}`,
          ...(pending.some((p) => p.path === "readback") || cfg?.source === "genesis"
            ? { next: ["defend", "on"] as const }
            : {}),
        }
      : {
          ...obsProv,
          kind: "absent",
          state: "not_deployed",
          stacks,
          at,
          words: licensed
            ? DEFEND_DEPLOYMENT_WORDS.not_deployed_licensed
            : DEFEND_DEPLOYMENT_WORDS.not_deployed_unlicensed,
        };
  if (stacks === "partial")
    return {
      ...obsProv,
      kind: "partial",
      state: "deploying",
      at,
      stacks,
      words: `${DEFEND_DEPLOYMENT_WORDS.deploying(dateTimeWords(since ?? at))} CloudFormation shows an incomplete Defend deployment.`,
    };
  if (cfg === null || !matches)
    return {
      ...obsProv,
      kind: "verifying",
      state: "deploying",
      at,
      words: defendEvidenceUnavailable,
    };
  const evidence =
    expiredEvidence ?? (record === null ? "unverified" : await verify?.(record).catch(() => "unverified"));
  if (evidence !== "settled")
    return {
      ...obsProv,
      kind: "verifying",
      state: "deploying",
      at,
      words:
        evidence === "recorded"
          ? "The applier recorded the deployment. Settlement is not verified here."
          : defendEvidenceUnavailable,
      next: ["defend", "readback"],
    };
  try {
    const tick = await heartbeat(read.release);
    if (tick !== null && since !== null && tick >= Math.max(since, cfg.since_ms ?? 0) && tick <= now) {
      if (now - tick <= HEARTBEAT_STALE_S * 1000)
        return {
          ...obsProv,
          kind: "active",
          state: "running",
          at,
          words: `Defend deployment verified — ${DEFEND_DEPLOYMENT_WORDS.running(dateTimeWords(tick))}`,
          heartbeat: tick,
          ...(read.notices === undefined || read.notices.length === 0 ? {} : { notices: read.notices }),
        };
      return {
        ...makeUnread("unavailable"),
        at,
        readAt: new Date(at).toISOString(),
        observedReadAt: true,
        stacks,
        heartbeat: tick,
        words: `${DEFEND_DEPLOYMENT_WORDS.read_failed("unavailable", dateTimeWords(now), formatLastKnown(lastKnown))} Defend deployment is not known. The last verifier self-check is stale.`,
      };
    }
  } catch (err) {
    const cause = readCauseOf(err);
    return {
      ...makeUnread(cause),
      at,
      readAt: new Date(at).toISOString(),
      observedReadAt: true,
      stacks,
      words: `${DEFEND_DEPLOYMENT_WORDS.read_failed(cause, dateTimeWords(now), formatLastKnown(lastKnown))} Defend stacks were confirmed. The verifier self-check could not be read. The verifier returned no usable verdict. Check Defend setup in Install.`,
    };
  }
  return {
    ...obsProv,
    kind: "verifying",
    state: "deploying",
    at,
    words: `${DEFEND_DEPLOYMENT_WORDS.deploying(dateTimeWords(since ?? at))} Defend stacks were confirmed. A fresh verifier self-check is pending.`,
  };
}

export async function readDefendHeartbeat(
  state: Pick<StateStore, "getBytesWithEtag" | "scope">,
  release?: string,
): Promise<number | null> {
  const key = `${statePrefix(state.scope)}/${HEARTBEAT_REL}`;
  const read = await state.getBytesWithEtag(key, HEARTBEAT_MAX_BYTES, false);
  if (read === null) return null;
  if (!isHeartbeat(read.bytes) || read.lastModified === undefined) throw new Error("unread verifier heartbeat");
  if (release !== undefined && !Buffer.from(read.bytes).equals(heartbeatBytes(release))) return null;
  return read.lastModified;
}

const perRequest = new WeakMap<RequestContext, Promise<ObservedDefend | null>>();
const lastKnownByDeps = new WeakMap<ConsoleDeps, ObservedDefendLastKnown>();

export function deploymentOf(ctx: RequestContext, state?: FoldState | null): Promise<ObservedDefend | null> {
  const read = ctx.deps.defendDeployment;
  if (read === undefined) {
    if (!ctx.deps.config.installedScanner) return Promise.resolve(null);
    const nowMs = ctx.now.getTime();
    const readAt = ctx.now.toISOString();
    if (state !== undefined && state !== null && !hasDefendAttempt(state)) {
      return Promise.resolve({
        kind: "absent",
        state: "not_deployed",
        at: nowMs,
        source: "defendDeployment",
        readAt,
        words: isDefendLicensed(state)
          ? DEFEND_DEPLOYMENT_WORDS.not_deployed_licensed
          : DEFEND_DEPLOYMENT_WORDS.not_deployed_unlicensed,
      });
    }
    return Promise.resolve({
      kind: "read_failed",
      state: "read_failed",
      at: nowMs,
      source: "defendDeployment",
      readAt,
      readCause: "unavailable",
      words: DEFEND_DEPLOYMENT_WORDS.read_failed("unavailable", dateTimeWords(nowMs)),
    });
  }
  const prior = perRequest.get(ctx);
  if (prior !== undefined) return prior;
  const next = Promise.all([
    state === undefined ? (ctx.deps.authority?.fold().catch(() => null) ?? null) : state,
    captureRead("defendDeployment", ctx.now, read),
  ]).then(async ([fold, readResult]) => {
    const receipt = readResult.kind === "ok" ? readResult.value : null;
    const priorKnown = lastKnownByDeps.get(ctx.deps);
    const observed = await observedDefend(
      fold,
      receipt,
      (release) => readDefendHeartbeat(ctx.deps.store.state, release),
      ctx.now.getTime(),
      ctx.deps.deploymentEvidence,
      { result: readResult, ...(priorKnown === undefined ? {} : { lastKnown: priorKnown }) },
    );
    const state = defendStateOf(observed);
    if (state !== "read_failed") {
      lastKnownByDeps.set(ctx.deps, { state, readAt: observed.readAt ?? new Date(observed.at).toISOString() });
    }
    return observed;
  });
  perRequest.set(ctx, next);
  return next;
}

export function deploymentNeedsAttention(status: ObservedDefend | null): boolean {
  return status !== null && status.kind !== "absent" && status.kind !== "active";
}

export function deploymentText(s: ObservedDefend): string {
  const at = dateTimeWords(s.at);
  const source =
    s.stacks === "unread"
      ? DEFEND_DEPLOYMENT_WORDS.source_cloudformation_attempted
      : s.kind === "read_failed" && s.stacks === undefined
        ? DEFEND_DEPLOYMENT_WORDS.source_status
        : s.journal === true
          ? DEFEND_DEPLOYMENT_WORDS.source_evidence
          : s.kind === "absent" && s.stacks === undefined
            ? DEFEND_DEPLOYMENT_WORDS.source_status
            : DEFEND_DEPLOYMENT_WORDS.source_cloudformation;
  const beat = s.heartbeat === undefined ? "" : ` Verifier self-check at ${dateTimeWords(s.heartbeat)}.`;
  return `${s.words}${s.issue === undefined ? "" : ` ${s.issue}`} ${source} at ${at}.${beat}`;
}

export function deploymentLine(s: ObservedDefend | null): string {
  if (s === null) return "";
  const help = s.kind === "refused" ? ' <a href="/runbooks/R-defend-selfcheck">Defend deployment help</a>' : "";
  const command =
    s.next === undefined
      ? ""
      : ` ${terminalCommand(s.next, s.next[0] === "uninstall" ? administratorTerminalSession() : s.next[1] === "on" ? OPERATOR_SESSION : undefined)}`;
  const inner = `${escHtml(deploymentText(s))}${command}${help}`;
  const state = defendStateOf(s);
  if (deploymentNeedsAttention(s)) {
    const tone = s.kind === "read_failed" || s.kind === "refused" ? "bad" : "warn";
    return noticeBox({
      tone,
      messageHtml: inner,
      attrs: ` data-defend-deployment="${s.kind}" data-defend-state="${state}"`,
    });
  }
  const notices = (s.notices ?? [])
    .map((n) => noticeBox({ tone: "warn", messageHtml: escHtml(n), attrs: " data-defend-notice" }))
    .join("");
  return `<p data-defend-deployment="${s.kind}" data-defend-state="${state}">${inner}</p>${notices}`;
}
