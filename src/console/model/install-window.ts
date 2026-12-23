import { createHash } from "node:crypto";
import type { FoldState } from "../../authority/kernel/fold.js";
import { BOOTSTRAP_CLOSE_COMMAND, bootstrapExpiredLine, bootstrapWindowState } from "../../gate/mode.js";
import { hubWatchOrganization } from "../../install/hub-names.js";
import { releaseCommand } from "../../release/command.js";
import { escHtml } from "../../render/escape.js";
import { noticeBox } from "../components.js";
import type { NeedRow } from "../pages/health-links.js";
import type { ParameterStackRead } from "../routes/footprint.js";
import { commandBlock, OPERATOR_SESSION } from "../terminal-command.js";
import type { RequestContext } from "../types.js";
import { failureCopy } from "../words/failure-copy.js";
import { destinations } from "../words/read-failures.js";
import { isoDateTimeWords } from "../words/when.js";
import { captureRead, type ReadCause, type ReadResult, readCauseOf, readFailedBadge } from "./read-model.js";

export const INSTALL_WINDOW_CLOSE_COMMAND = BOOTSTRAP_CLOSE_COMMAND;

const SIGNED_CLOSE_COMMAND = releaseCommand("upgrade");

const SHA_YES = createHash("sha256").update("yes", "utf8").digest("hex");
const SHA_NO = createHash("sha256").update("no", "utf8").digest("hex");

export type InstallWindowKind = "open" | "expired_marker_unclosed" | "closed" | "unknown" | "read_failed";

export type InstallWindowStatus = {
  readonly liveOpen: boolean | null;
  readonly signedOpen: boolean | null;
  readonly liveValue: string | null;
  readonly signedValue: string | null;
  readonly readAt: string;
  readonly source: string;
  readonly cause?: ReadCause;
  readonly closeCommand: string | null;
} & (
  | { readonly kind: "read_failed"; readonly line: import("../words/failure-copy.js").FailureCopy }
  | { readonly kind: Exclude<InstallWindowKind, "read_failed">; readonly line: string }
);

/** Read the signed desired GateBootstrap value ("yes" | "no" | null) from the folded ledger. */
export function signedGateBootstrap(state: FoldState | null): string | null {
  if (state === null) return null;
  const row =
    state.install_records?.params?.find((p) => p.stack === "gate" && p.name === "GateBootstrap") ??
    state.genesis?.params?.find((p) => p.stack === "gate" && p.name === "GateBootstrap");
  if (row === undefined) return null;
  if (row.shown === "yes" || row.shown === "no") return row.shown;
  if (row.value_sha256 === SHA_YES) return "yes";
  if (row.value_sha256 === SHA_NO) return "no";
  return row.shown;
}

/** Compute the canonical install-window status from signed desired state and live gate-stack readback. */
export function installWindowFromRead(
  state: FoldState | null,
  stackRead: ReadResult<ParameterStackRead>,
  now: Date,
): InstallWindowStatus {
  const signedValue = signedGateBootstrap(state);
  const signedOpen = signedValue === "yes" ? true : signedValue === "no" ? false : null;
  if (stackRead.kind === "failed") {
    return {
      kind: "read_failed",
      liveOpen: null,
      signedOpen,
      liveValue: null,
      signedValue,
      readAt: stackRead.readAt,
      source: stackRead.source,
      cause: stackRead.cause,
      closeCommand: INSTALL_WINDOW_CLOSE_COMMAND,
      line: readFailedBadge(stackRead, "window"),
    };
  }
  if (stackRead.kind === "absent") {
    return {
      kind: "unknown",
      liveOpen: null,
      signedOpen,
      liveValue: null,
      signedValue,
      readAt: stackRead.readAt,
      source: stackRead.source,
      closeCommand: INSTALL_WINDOW_CLOSE_COMMAND,
      line: "",
    };
  }
  const gateCheck = stackRead.value.checks.gate;
  if (gateCheck?.failure !== undefined) {
    const failed = {
      liveOpen: null,
      signedOpen,
      liveValue: null,
      signedValue,
      readAt: stackRead.readAt,
      source: stackRead.source,
      closeCommand: INSTALL_WINDOW_CLOSE_COMMAND,
    };
    const at = isoDateTimeWords(stackRead.readAt);
    const status = failureCopy`wardensec-gate at ${at}: ${gateCheck.failure}`;
    if (gateCheck.status !== undefined) return { ...failed, kind: "unknown", line: status };
    return {
      ...failed,
      kind: "read_failed",
      cause: gateCheck.cause ?? readCauseOf({ name: gateCheck.failure }),
      line:
        gateCheck.cause !== undefined
          ? status
          : failureCopy`Read failed at ${at}: ${gateCheck.failure} (wardensec-gate). ${destinations.window}`,
    };
  }
  const liveValue = gateCheck?.verified === true ? (gateCheck.params?.GateBootstrap ?? null) : null;
  const window = bootstrapWindowState({
    marker: liveValue,
    stackCreatedAtMs: gateCheck?.createdMs,
    nowMs: now.getTime(),
  });
  const at = isoDateTimeWords(stackRead.readAt);
  const signedTarget = signedValue ?? "unknown";
  const hub = stackRead.value.checks.hub;
  const organizationScoped =
    hubWatchOrganization(state?.genesis?.params ?? []) || (hub?.verified === true && Boolean(hub.params?.OrgId));
  const closeCommand =
    state?.genesis == null ? INSTALL_WINDOW_CLOSE_COMMAND : organizationScoped ? null : SIGNED_CLOSE_COMMAND;
  const comparison = `Signed ${signedTarget} · running ${liveValue} (read at ${at}).`;
  const base = { signedOpen, liveValue, signedValue, readAt: stackRead.readAt, source: stackRead.source, closeCommand };
  switch (window?.kind) {
    case "open":
      return {
        ...base,
        kind: "open",
        liveOpen: state?.genesis == null,
        line:
          state?.genesis == null
            ? `Install window: OPEN (live: yes, signed target: ${signedTarget}, read at ${at}). Ends by ${new Date(window.expiresMs).toISOString()}.`
            : `The first signature ended unsigned setup access. The install stack marker still reads yes. ${comparison}`,
      };
    case "expired_marker_unclosed":
      return {
        ...base,
        kind: window.kind,
        liveOpen: false,
        line: `${bootstrapExpiredLine(window.expiresMs)} ${comparison}`,
      };
    case "closed":
      return { ...base, kind: "closed", liveOpen: false, line: `Install window closed. ${comparison}` };
    default:
      return {
        ...base,
        kind: "unknown",
        liveOpen: null,
        line:
          liveValue === "yes"
            ? `The install window deadline could not be read because the creation time is missing. Check the gate stack events. ${comparison}`
            : "",
      };
  }
}

/** Read BOTH signed desired GateBootstrap and live gate stack parameter via ReadResult<T>. */
export async function readInstallWindow(
  ctx: Pick<RequestContext, "deps" | "now">,
  state?: FoldState | null,
): Promise<InstallWindowStatus> {
  const [fold, stackRead] = await Promise.all([
    state === undefined ? (ctx.deps.authority?.fold?.().catch(() => null) ?? null) : state,
    captureRead("hubParameterStack", ctx.now, ctx.deps.hubParameterStack),
  ]);
  return installWindowFromRead(fold, stackRead, ctx.now);
}

/** A live yes needs review even after the clock has refused unsigned setup. */
export function installWindowNeedsClose(
  w: InstallWindowStatus | null | undefined,
): w is InstallWindowStatus & { readonly liveValue: "yes" } {
  return w?.liveValue === "yes";
}

export function installWindowCloseHtml(w: InstallWindowStatus): string {
  return w.closeCommand === null
    ? "Ask your AWS Organizations administrator to review the gate stack marker."
    : `Close the stack marker with ${commandBlock(w.closeCommand, OPERATOR_SESSION)}.`;
}

/** Render the open or expired window, or an unread-state diagnostic. */
export function installWindowNoticeHtml(w: InstallWindowStatus | null | undefined): string {
  if (w == null || w.kind === "closed" || (w.kind === "unknown" && w.line === "")) return "";
  if (installWindowNeedsClose(w)) {
    return noticeBox({
      tone: "bad",
      heading: w.liveOpen
        ? "Install window open"
        : w.kind === "expired_marker_unclosed"
          ? "Install window expired"
          : "Install stack marker still reads yes",
      messageHtml: `${escHtml(w.line)} ${installWindowCloseHtml(w)}`,
      next: { href: "/install/reference/parameters#param-gate-GateBootstrap", label: "Review Parameters" },
      attrs: ` data-install-window="${w.kind}"`,
    });
  }
  return noticeBox({
    tone: "warn",
    messageHtml: escHtml(w.line),
    attrs: ` data-install-window="${w.kind}"`,
  });
}

/** Health Needs-a-person row while the stack marker still reads yes. */
export function installWindowNeedRow(w: InstallWindowStatus | null | undefined): readonly NeedRow[] {
  if (w?.kind === "read_failed") {
    return [
      {
        check: "assurance.drift",
        kind: "unknown",
        text: w.line,
        code: null,
        since: null,
        due: null,
        act: { text: "Review Parameters", href: "/install/reference/parameters#param-gate-GateBootstrap" },
      },
    ];
  }
  if (!installWindowNeedsClose(w)) return [];
  return [
    {
      check: "assurance.drift",
      kind: "fail",
      text: w.line,
      ...(w.closeCommand === null ? {} : { command: w.closeCommand }),
      act: { text: "Review Parameters", href: "/install/reference/parameters#param-gate-GateBootstrap" },
      since: null,
      due: null,
      code: null,
    },
  ];
}
